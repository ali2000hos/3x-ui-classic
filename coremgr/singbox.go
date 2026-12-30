package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const SingBox = "sing-box"
const singPrefix = "inbound-sb-"

func SingName(id int) string { return singPrefix + strconv.Itoa(id) }
func singName(name string) bool {
	id, e := strconv.Atoi(strings.TrimPrefix(name, singPrefix))
	return e == nil && id >= 0 && name == SingName(id)
}

func singReleases(platform, arch string, musl bool) []Release {
	if platform != "linux" || arch != "amd64" && arch != "arm64" {
		return nil
	}
	var out []Release
	for _, p := range []struct {
		version              string
		amd64, arm64         string
		muslAMD64, muslARM64 string
	}{
		{"1.14.12",
			"46c37c49897680f296d2af2b142ddc02fce6f9db139ffbf51b61389f6c22be2a", "7dcf7445d816d8a0069255625a70836bb1ff5750c7422d8a13ce74c0a3a19ff6",
			"af599c3122826740e6bf7fd17f5bda17727d997a7c84e915715ca2c3602568ba", "2b082a0057182ef7aa8fce812739c5f82d9d4474365bf9a9b1747971705beec1"},
		{"1.14.11",
			"4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec", "ec4d676f4f92b6f75065eb9b8e5ea9a3f4181d0624ba1517b5bebd4409bf4182",
			"95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e", "e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a"},
	} {
		base := "sing-box-" + p.version + "-linux-" + arch
		amd, arm := p.amd64, p.arm64
		files := map[string]string{}
		if musl {
			base += "-musl"
			amd, arm = p.muslAMD64, p.muslARM64
		} else {
			files[base+"/libcronet.so"] = "libcronet.so"
		}
		files[base+"/sing-box"] = "core"
		digest := amd
		if arch == "arm64" {
			digest = arm
		}
		out = append(out, Release{Version: p.version, URL: "https://github.com/SagerNet/sing-box/releases/download/v" + p.version + "/" + base + ".tar.gz", SHA256: digest, Files: files})
	}
	return out
}

func init() {
	loader := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	_, err := os.Stat("/lib/ld-musl-" + loader + ".so.1")
	Register(Driver{Kind: SingBox, Title: "sing-box", Notice: "Linux amd64 / arm64. Manage listeners, versions and rollback through Inbounds. Readiness checks only the loopback API socket.", Releases: singReleases(runtime.GOOS, runtime.GOARCH, err == nil), Validate: validateSing, Proxy: func(Instance) bool { return false }, Ready: singReady, Prepare: func(i Instance, dir, bin string) (Launch, error) {
		return Launch{Args: []string{"run", "-D", dir, "-c", "stdin"}, Env: []string{"LD_LIBRARY_PATH=" + bin}, Check: func() error {
			l, e := net.Listen("tcp4", singAPI(i))
			if e != nil {
				return errors.New("sing-box API port already occupied")
			}
			return l.Close()
		}}, nil
	}})
	registerVPN()
}

func singAPI(i Instance) string { return "127.0.0.1:" + i.Options["apiPort"] }
func singReady(i Instance) bool {
	conn, e := net.DialTimeout("tcp4", singAPI(i), 250*time.Millisecond)
	if e != nil {
		return false
	}
	conn.Close()
	return true
}

func validateSing(i Instance) error {
	ports := instancePorts(i)
	if !singName(i.Name) || len(ports) < 2 || ports[1] < 1024 || strconv.Itoa(ports[1]) != i.Options["apiPort"] {
		return errors.New("invalid sing-box instance or API port")
	}
	for k, p := range ports {
		if p < 1 || p > 65535 || slices.Contains(ports[:k], p) {
			return errors.New("invalid or duplicate sing-box port")
		}
	}
	var cfg struct {
		Experimental struct {
			Clash struct {
				Address string `json:"external_controller"`
				Secret  string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if json.Unmarshal([]byte(i.Options["config"]), &cfg) != nil || cfg.Experimental.Clash.Address != singAPI(i) || strings.TrimSpace(cfg.Experimental.Clash.Secret) == "" {
		return errors.New("a protected local sing-box controller is required")
	}
	return nil
}

func (m *Manager) CheckSing(i Instance) error {
	bin, e := m.checkSing(i)
	if e != nil {
		return e
	}
	// the program may take seconds, the other cores do not wait for it
	return m.checkSingBinary(bin, i.Options["config"])
}

func (m *Manager) checkSing(i Instance) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || i.Kind != SingBox {
		return "", errors.New("invalid sing-box instance")
	}
	if old, ok := m.instances[i.Name]; ok && old.Kind != SingBox {
		return "", errors.New("reserved instance name in use")
	}
	if e := m.validate(i); e != nil {
		return "", e
	}
	r, _ := find(i.Kind, i.Version)
	bin := m.bin(i.Kind, i.Version)
	if verify(bin, r) != nil {
		return "", errors.New("install the selected sing-box version in Core Manager first")
	}
	return bin, nil
}

func (m *Manager) checkSingBinary(bin, config string) error {
	dir, e := os.MkdirTemp(m.root, ".sing-check-")
	if e != nil {
		return errors.New("cannot create private sing-box check directory")
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(bin, "core"), "check", "-D", dir, "-c", "stdin")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "LD_LIBRARY_PATH=" + bin}
	cmd.Stdin = strings.NewReader(config)
	// Parser output can contain entire credentials. Never include it in events or API errors.
	if cmd.Run() != nil {
		return errors.New("sing-box rejected the configuration or check timed out")
	}
	return nil
}

func (m *Manager) SyncSing(i Instance, force bool) error {
	if i.Kind != SingBox || !singName(i.Name) || i.Name == SingName(0) {
		return errors.New("invalid sing-box instance")
	}
	return m.syncInbound(i, force)
}
func (m *Manager) SingEpoch(name string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.jobs[name]; m.instances[name].Kind == SingBox && c != nil && c.alive() {
		return c.started.UnixNano()
	}
	return 0
}
func (m *Manager) SingNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var names []string
	for n, i := range m.instances {
		if i.Kind == SingBox {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

// HoldSing keeps an inbound that may not run now: its service identity files, and its
// versions and ports as reservations, also when it was never started since the panel is up.
func (m *Manager) HoldSing(i Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.instances[i.Name]
	if m.closed || i.Kind != SingBox || !singName(i.Name) || ok && old.Kind != SingBox {
		return
	}
	if i.Version == "" { // unreadable settings
		if !ok {
			return
		}
		i = old
	}
	c := m.jobs[i.Name]
	if c == nil {
		c = &child{}
		m.jobs[i.Name] = c
	}
	if old.Enabled {
		c.stop()
		c.event("stopped by inbound policy")
	}
	i.Enabled = false
	i.Options = map[string]string{"apiPort": i.Options["apiPort"], "ports": i.Options["ports"]}
	m.instances[i.Name] = i
}

func (m *Manager) DropSing(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.instances[name].Kind != SingBox || !singName(name) {
		return
	}
	m.jobs[name].stop()
	delete(m.jobs, name)
	delete(m.instances, name)
	_ = os.RemoveAll(filepath.Join(m.root, "data", name))
}

// SingTorPort resolves an existing Core Manager instance. Tor must never be
// launched by sing-box using command-line options supplied by an inbound.
func (m *Manager) SingTorPort(name string) (int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.instances[name]
	if i.Kind != "tor" {
		return 0, false
	}
	c := m.jobs[name]
	return i.Port, i.Enabled && c != nil && c.alive() && c.ready
}
