package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const MieruServer = "mieru-server"
const MieruClient = "mieru-client"

func MieruName(id int) string { return "inbound-mi-" + strconv.Itoa(id) }

func mieruReleases(binary, platform, arch string) []Release {
	if platform != "linux" {
		return nil
	}
	var releases []Release
	for _, pin := range []struct{ exe, v, cpu, sha string }{
		{"mieru", "3.41.0", "amd64", "744e1c0806eb6c44f2ec9ff004dd4b51ddd5da67e0b77099595d4bf4599095d3"},
		{"mieru", "3.41.0", "arm64", "7c959a3a095cecf6caeb77914a097654367e03ad74997de6fad2820675bbcc9a"},
		{"mieru", "3.41.0", "armv7", "8ce7126152a4ab6b9fa4054b9fd4fd038949fa8cf7d9a29435d34fa58e107cf1"},
		{"mieru", "3.41.0", "riscv64", "102a16a0fe07abaef0eee89b6b0dd0fb509a62d94d5c25fefa7d55f63de1b776"},
		{"mita", "3.41.0", "amd64", "a6bc657c41135d576bb1d07cdfdcdf806c4185ee0256a0cff12c30adc384b2d5"},
		{"mita", "3.41.0", "arm64", "3bf1de725a6375a39fe63295cbda96a82d34312deb057658012fab1fa2639300"},
		{"mieru", "3.40.0", "amd64", "f08a4fd67eaa2819a30dda62ad6c2955dfd898563da133040f800b9ad3e2401f"},
		{"mieru", "3.40.0", "arm64", "64e18982ad5a4bace2b055acea7269d900ba8259377630051aca9066046b879c"},
		{"mieru", "3.40.0", "armv7", "2b124c7cf56b99af6033b76e38df9e2389eb3ee6d1e06d3042e56e189c7ec978"},
		{"mieru", "3.40.0", "riscv64", "cddac88f0ef976e6e19cd22149fbda1d90d3f32289a7fe8bf1e6b39401e10c11"},
		{"mita", "3.40.0", "amd64", "635dc431d5847cbd9567ed525ea55cc924949785617c6a5396bdd694917342a7"},
		{"mita", "3.40.0", "arm64", "98d349cc21ea4d4a79a31c25eabdd39af4a7f6f3cf9f7d7a0a3eebda9ab70d76"},
	} {
		if pin.cpu == arch && pin.exe == binary {
			releases = append(releases, Release{Version: "v" + pin.v, URL: "https://github.com/enfein/mieru/releases/download/v" + pin.v + "/" + binary + "_" + pin.v + "_linux_" + arch + ".tar.gz", SHA256: pin.sha, Files: map[string]string{binary: "core"}})
		}
	}
	return releases
}

func init() {
	transport := Field{Key: "protocol", Label: "Transport", Options: []string{"TCP", "UDP"}}
	Register(Driver{Kind: MieruServer, Title: "Mieru Server (mita)", Notice: "Configure in Inbounds. Linux 6.7 or later with Landlock, amd64 / arm64, SYS_CHROOT. Each change restarts that listener. All interfaces. Private and loopback destinations are denied by address and by DNS name, but a hand-crafted request with an empty name bypasses this in mita over UDP, and also over TCP when XUI_MIERU_UNCONFINED=true lets it start without Landlock. Give accounts to trusted users only.",
		Releases: mieruReleases("mita", runtime.GOOS, runtime.GOARCH), Fields: []Field{transport, {Key: "users", Secret: true}}, Proxy: func(Instance) bool { return false }, Validate: validateMieru, Prepare: prepareMieru})
	// A SOCKS greeting creates a remote underlay even without a request. Only check the local bind.
	Register(Driver{Kind: MieruClient, Title: "Mieru Client", Notice: "Loopback SOCKS5, management RPC disabled. One remote server and transport per instance.",
		Releases: mieruReleases("mieru", runtime.GOOS, trustArch()), Fields: []Field{transport, {Key: "address", Label: "Server host:port"}, {Key: "username", Label: "Username", Secret: true}, {Key: "password", Label: "Password", Secret: true}}, Proxy: func(Instance) bool { return true }, Ready: dnsSocketReady, Validate: validateMieru, Prepare: prepareMieru})
}

// mieruConfined refuses a kernel that cannot keep mita away from local services,
// unless the operator accepted that.
func mieruConfined(abi int) error {
	if abi >= 4 || strings.EqualFold(os.Getenv("XUI_MIERU_UNCONFINED"), "true") {
		return nil
	}
	return errors.New("this system cannot keep Mieru users away from local services: Linux 6.7 or later with Landlock is needed. To run it anyway, set XUI_MIERU_UNCONFINED=true for the panel service")
}

func MieruAccount(u TrustTunnelUser) bool {
	return u.Valid() && u.MaxConnections == 0 && len(u.Username) <= 64 && len(u.Password) >= 12 && len(u.Password) <= 64
}

func MieruLink(host string, port int, protocol string, u TrustTunnelUser) string {
	if !MieruAccount(u) || port < 1 || port > 65535 || !trustHost(host) || (protocol != "TCP" && protocol != "UDP") {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	q := url.Values{"profile": {"xui-" + strconv.Itoa(port)}, "port": {strconv.Itoa(port)}, "protocol": {protocol}}
	return (&url.URL{Scheme: "mierus", User: url.UserPassword(u.Username, u.Password), Host: host, RawQuery: q.Encode()}).String()
}

func validateMieru(i Instance) error {
	o := i.Options
	if o["protocol"] != "TCP" && o["protocol"] != "UDP" {
		return errors.New("select Mieru TCP or UDP")
	}
	if i.Kind == MieruClient {
		if !validPaqetTarget(o["address"]) || !MieruAccount(TrustTunnelUser{Username: o["username"], Password: o["password"]}) {
			return errors.New("invalid Mieru address or credentials")
		}
		return nil
	}
	users, err := trustUsers(i)
	if err != nil || o["listen"] != "0.0.0.0" && o["listen"] != "::" && o["listen"] != "" || !trustHost(o["address"]) {
		return errors.New("Mieru needs users, a public host without port and wildcard listen")
	}
	for _, u := range users {
		if !MieruAccount(u) {
			return errors.New("invalid Mieru user or unsupported session limit")
		}
	}
	return nil
}

func prepareMieru(i Instance, dir, bin string) (Launch, error) {
	if !trustedVPNDir(dir) {
		return Launch{}, errors.New("Mieru requires a private data directory without symlinks")
	}
	o := i.Options
	binding := map[string]any{"port": i.Port, "protocol": o["protocol"]}
	conf := map[string]any{"loggingLevel": "ERROR"}
	launch := Launch{Args: []string{"run"}}
	if i.Kind == MieruClient {
		h, p, _ := net.SplitHostPort(o["address"])
		binding["port"], _ = strconv.Atoi(p)
		srv := map[string]any{"portBindings": []any{binding}}
		if net.ParseIP(h) != nil {
			srv["ipAddress"] = h
		} else {
			srv["domainName"] = h
		}
		user := map[string]string{"name": o["username"], "password": o["password"]}
		conf["profiles"] = []any{map[string]any{"profileName": "default", "user": user, "servers": []any{srv}}}
		conf["activeProfile"] = "default"
		conf["socks5Port"] = i.Port
		launch.Env = []string{"MIERU_CONFIG_JSON_FILE=" + filepath.Join(dir, "mieru.json")}
	} else {
		// mita otherwise writes global metrics in /var/lib/mita. Chroot per inbound
		// and block metrics persistence inside it so every process has a fresh epoch.
		if err := trustFile(dir, "var", nil); err != nil {
			return Launch{}, errors.New("cannot isolate Mieru metrics")
		}
		if err := os.Mkdir(filepath.Join(dir, "etc"), 0700); err != nil && !os.IsExist(err) {
			return Launch{}, err
		}
		if !trustedVPNDir(filepath.Join(dir, "etc")) {
			return Launch{}, errors.New("unsafe Mieru resolver directory")
		}
		if len(filepath.Join(dir, "rpc.sock")) >= 108 {
			return Launch{}, errors.New("Mieru socket path too long")
		}
		for _, path := range []string{"core", "rpc.sock"} {
			if err := os.Remove(filepath.Join(dir, path)); err != nil && !os.IsNotExist(err) {
				return Launch{}, err
			}
		}
		if e := os.Link(filepath.Join(bin, "core"), filepath.Join(dir, "core")); e != nil {
			return Launch{}, e
		}
		resolv, e := os.ReadFile("/etc/resolv.conf")
		if e != nil {
			return Launch{}, e
		}
		if e = trustFile(filepath.Join(dir, "etc"), "resolv.conf", resolv); e != nil {
			return Launch{}, e
		}
		users, e := trustUsers(i)
		if e != nil {
			return Launch{}, e
		}
		list := []map[string]string{}
		for _, u := range users {
			list = append(list, map[string]string{"name": u.Username, "password": u.Password})
		}
		conf["users"] = list
		conf["portBindings"] = []any{binding}
		// mita checks IP literals only, so every destination goes through the panel's checked relay.
		port, secret, stop, e := publicRelay()
		if e != nil {
			return Launch{}, errors.New("cannot open the local Mieru egress relay")
		}
		launch.cleanup, launch.connectOnly = stop, port
		conf["egress"] = map[string]any{
			"proxies": []any{map[string]any{"name": "panel", "protocol": "SOCKS5_PROXY_PROTOCOL", "host": "127.0.0.1", "port": port, "socks5Authentication": map[string]string{"user": relayUser, "password": secret}}},
			"rules":   []any{map[string]any{"ipRanges": []string{"*"}, "domainNames": []string{"*"}, "action": "PROXY", "proxyNames": []string{"panel"}}},
		}
		// Socket is inside a mode-0700 directory instead of the system mita group.
		launch.Env = []string{"MITA_CONFIG_JSON_FILE=/mieru.json", "MITA_UDS_PATH=/rpc.sock", "MITA_INSECURE_UDS=1"}
	}
	data, e := json.Marshal(conf)
	if e == nil {
		e = trustFile(dir, "mieru.json", data)
	}
	if e != nil && launch.cleanup != nil {
		launch.cleanup()
	}
	return launch, e
}

// dropMitaFiles removes what mita needs only to start: its program and the accounts.
func (m *Manager) dropMitaFiles(i Instance) {
	if i.Kind == MieruServer {
		for _, file := range []string{"core", "mieru.json"} {
			_ = os.Remove(filepath.Join(m.root, "data", i.Name, file))
		}
	}
}

// v3.40/41 appctl/proto RPC uses field 1 for both the status enum and JSON
// metrics. Use wire-compatible messages over the private Unix socket only.
func (m *Manager) MieruStats(ctx context.Context, id int) ([]TrustTunnelStat, error) {
	socket := filepath.Join(m.root, "data", MieruName(id), "rpc.sock")
	conn, e := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if e != nil {
		return nil, e
	}
	defer conn.Close()
	const svc = "/mieru.appctl.ServerManagementService/"
	var status wrapperspb.Int32Value
	if conn.Invoke(ctx, svc+"GetStatus", &emptypb.Empty{}, &status) != nil || status.Value != 3 {
		return nil, errors.New("Mieru is not running")
	}
	var raw wrapperspb.StringValue
	if err := conn.Invoke(ctx, svc+"GetMetrics", &emptypb.Empty{}, &raw); err != nil {
		return nil, err
	}
	var stats struct {
		Users map[string]struct{ UploadBytes, DownloadBytes int64 }
	}
	if err := json.Unmarshal([]byte(raw.Value), &stats); err != nil {
		return nil, err
	}
	rows := make([]TrustTunnelStat, 0, len(stats.Users))
	for name, s := range stats.Users {
		rows = append(rows, TrustTunnelStat{Username: name, Outbound: s.UploadBytes, Inbound: s.DownloadBytes})
	}
	return rows, nil
}

func (m *Manager) mieruReady(name string) bool {
	id, _ := strconv.Atoi(strings.TrimPrefix(name, "inbound-mi-"))
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, e := m.MieruStats(ctx, id)
	return e == nil
}
