package coremgr

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAetherReleases(t *testing.T) {
	if len(aetherReleases("windows", "amd64"))+len(aetherReleases("linux", "mips")) != 0 {
		t.Fatal("unsupported target")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		releases := aetherReleases("linux", arch)
		if len(releases) != 2 {
			t.Fatal("missing rollback release")
		}
		for _, r := range releases {
			h, e := hex.DecodeString(r.SHA256)
			if e != nil || len(h) != 32 || !strings.Contains(r.URL, "/download/"+r.Version+"/") || r.Files["aether"] != "core" || r.Files["pt/psiphon-tunnel-core"] == "" {
				t.Fatal(r)
			}
		}
	}
}
func TestAetherModes(t *testing.T) {
	for _, mode := range append([]string{""}, aetherModes...) {
		err := validateAether(Instance{Version: "v2.4.0", Options: map[string]string{"mode": mode}})
		if (err == nil) != (mode == "psiphon") {
			t.Fatalf("v2.4.0 allowed mode %q incorrectly: %v", mode, err)
		}
	}
	for _, mode := range aetherModes {
		t.Run(mode, func(t *testing.T) {
			i := Instance{Port: 30901, Options: map[string]string{"mode": mode, "psiphonMode": "auto", "country": "de", "family": "both"}}
			spec, e := prepareAether(i, "/private/a", "/bin/a")
			if e != nil {
				t.Fatal(e)
			}
			args := spec.Args
			has := func(k string) bool { return slices.Contains(args, k) }
			value := func(k string) string {
				p := slices.Index(args, k)
				if p < 0 || p+1 >= len(args) {
					return ""
				}
				return args[p+1]
			}
			if !has("--tls-verify") || value("--config") != filepath.Join("/private/a", "aether.toml") {
				t.Fatal(args)
			}
			if mode == "psiphon-over-warp" {
				if value("--psiphon-bind") != addr(i) || value("--bind") != "127.0.0.1:0" || !has("--psiphon") {
					t.Fatal(args)
				}
			} else if value("--bind") != addr(i) {
				t.Fatal(args)
			}
			if mode == "warp-over-psiphon" && (!has("--psiphon-reverse") || !has("--h2") || has("--wg") || value("--psiphon-bind") != "127.0.0.1:0") {
				t.Fatal(args)
			}
			if strings.Contains(mode, "psiphon") {
				if value("--psiphon-region") != "DE" || value("--psiphon-dir") != filepath.Join("/private/a", "psiphon") || value("--psiphon-bin") != filepath.Join("/bin/a", "pt", "psiphon-tunnel-core") {
					t.Fatal(args)
				}
			} else if has("--psiphon-region") || has("--psiphon-mode") {
				t.Fatal(args)
			}
		})
	}
	for k, v := range map[string]string{"mode": "--config", "family": "--bind", "country": "a;", "psiphonMode": "custom", "args": "--tls"} {
		if validateAether(Instance{Options: map[string]string{k: v}}) == nil {
			t.Fatal(k)
		}
	}
}

// Optional offline smoke check. Pass a pinned local archive. CLI --version
// parses preceding flags but exits before creating listeners or registering.
func TestAetherOfflineCLI(t *testing.T) {
	file := os.Getenv("AETHER_TEST_ARCHIVE")
	if file == "" {
		t.Skip("no Aether archive")
	}
	sum, e := digest(file)
	if e != nil {
		t.Fatal(e)
	}
	var r Release
	for _, candidate := range aetherReleases(runtime.GOOS, runtime.GOARCH) {
		if candidate.SHA256 == sum {
			r = candidate
		}
	}
	if r.Version == "" {
		t.Fatal("archive digest or platform mismatch")
	}
	f, e := os.Open(file)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	dir, bin := t.TempDir(), t.TempDir()
	if e = extract(f, bin, r); e != nil {
		t.Fatal(e)
	}
	if e = verify(bin, r); e != nil {
		t.Fatal(e)
	}
	for _, mode := range aetherModes {
		if r.Version == "v2.4.0" && mode != "psiphon" {
			continue
		}
		spec, e := prepareAether(Instance{Version: r.Version, Port: 1819, Options: map[string]string{"mode": mode, "family": "both", "country": "DE", "psiphonMode": "auto"}}, dir, bin)
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, filepath.Join(bin, "core"), append(spec.Args, "--version")...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir}
		out, e := cmd.CombinedOutput()
		cancel()
		if e != nil || !strings.Contains(string(out), strings.TrimPrefix(r.Version, "v")) {
			t.Fatalf("%s %s: %v %s", r.Version, mode, e, out)
		}
	}
}
