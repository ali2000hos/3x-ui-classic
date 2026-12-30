package coremgr

import (
	"context"
	"errors"
	"fmt"
	"github.com/goccy/go-yaml"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func paqetFixture(role string) Instance {
	o := map[string]string{"role": role, "localIP": "192.0.2.10", "interface": "eth0", "gatewayMAC": "02:00:00:00:00:01", "key": "test-only-not-a-real-credential", "conn": "3", "mtu": "1310"}
	if role == "client" {
		o["peer"] = "192.0.2.11:9090"
	}
	return Instance{Name: "alpha", Port: 13456, Kind: "paqet", Options: o}
}
func TestPaqetConfig(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		i := paqetFixture(role)
		dir := t.TempDir()
		spec, e := preparePaqet(i, dir, "")
		if e != nil {
			t.Fatal(e)
		}
		f := filepath.Join(dir, "paqet.yaml")
		info, e := os.Stat(f)
		if e != nil || info.Mode().Perm() != 0600 || strings.Contains(strings.Join(spec.Args, " "), i.Options["key"]) {
			t.Fatal("secret exposure")
		}
		b, e := os.ReadFile(f)
		if e != nil {
			t.Fatal(e)
		}
		var cfg struct {
			Role      string
			Transport struct{ Conn int }
			Socks5    []struct{ Listen string }
			Listen    struct{ Addr string }
		}
		if e = yaml.Unmarshal(b, &cfg); e != nil || cfg.Role != role || cfg.Transport.Conn != 3 {
			t.Fatal("invalid configuration", e)
		}
		if role == "client" && (len(cfg.Socks5) != 1 || cfg.Socks5[0].Listen != "127.0.0.1:13456") {
			t.Fatal("proxy not local")
		}
		if role == "server" && (cfg.Listen.Addr != ":13456" || len(cfg.Socks5) != 0) {
			t.Fatal("invalid server")
		}
		// Optional offline smoke: isolated container, no raw sockets, no network,
		// intentionally absent interface. Only the upstream parser should run.
		if bin := os.Getenv("TEST_PAQET_OFFLINE"); bin != "" {
			i.Options["interface"] = "missing_test0"
			if role == "client" {
				i.Options["forward"] = forwardFixture
				i.Options["rcvwnd"] = "1024"
				i.Options["sndwnd"] = "128"
			}
			spec, e = preparePaqet(i, dir, "")
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			b, e := exec.CommandContext(ctx, bin, spec.Args...).CombinedOutput()
			cancel()
			if e == nil || !strings.Contains(string(b), "missing_test0") || strings.Contains(string(b), "  - ") && strings.Count(string(b), "  - ") != 1 {
				t.Fatalf("expected only missing interface rejection, got %s", b)
			}
		}
	}
}
func TestPaqetValidation(t *testing.T) {
	for field, value := range map[string]string{"key": "short", "gatewayMAC": "bad", "interface": "lo;#", "localIP": "localhost", "peer": "[::1]:444", "role": "test", "conn": "0", "mtu": "1700", "mode": "unknown"} {
		i := paqetFixture("client")
		i.Options[field] = value
		if validatePaqet(i) == nil {
			t.Fatal(field)
		}
	}
	i := paqetFixture("client")
	i.Options["localIP"] = "2001:db8::1"
	i.Options["peer"] = "[2001:db8::2]:8765"
	p, e := paqetNetwork(i, "preview")
	if e != nil || !strings.Contains(p, "ip6 daddr 2001:db8::2 tcp dport 8765") || strings.Contains(p, i.Options["key"]) {
		t.Fatal("preview", e)
	}
	t.Setenv("XUI_PAQET_FIREWALL", "false")
	if _, e = paqetNetwork(i, "apply"); e == nil {
		t.Fatal("missing host opt-in")
	}
}
func TestPaqetTransactions(t *testing.T) {
	i := paqetFixture("server")
	table, owner, plan := paqetRules(i)
	if !strings.Contains(plan, "ip daddr 192.0.2.10 tcp dport 13456") {
		t.Fatal(plan)
	}
	state := "{\"nftables\":[]}"
	output := ""
	var changes []string
	mock := func(input string, args ...string) ([]byte, error) {
		switch args[0] {
		case "-j":
			return []byte(state), nil
		case "list":
			return []byte(output), nil
		case "-c":
			return nil, nil
		case "-f":
			changes = append(changes, input)
			return nil, nil
		}
		return nil, errors.New("unexpected call")
	}
	run := func(a string) {
		if _, e := paqetTransaction(i, a, mock); e != nil {
			t.Fatal(e)
		}
	}
	run("removeRules")
	run("apply")
	state = fmt.Sprintf("{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":%q}}]}", table)
	if _, e := paqetTransaction(i, "removeRules", mock); e == nil {
		t.Fatal("foreign table")
	}
	// as nft 1.0.6 and 1.1.7 print the installed table
	output = fmt.Sprintf("table inet %s {\n\tcomment %q\n\tchain incoming {\n\t\ttype filter hook prerouting priority raw; policy accept;\n", table, owner)
	chains := output + "\t}\n\n\tchain outgoing {\n\t\ttype filter hook output priority raw; policy accept;\n\t}\n}\n"
	for line := range strings.Lines(plan) {
		if _, rule, ok := strings.Cut(line, " incoming iifname "); ok {
			output += "\t\tiifname " + rule
		}
	}
	output += "\t}\n\n\tchain outgoing {\n\t\ttype filter hook output priority raw; policy accept;\n"
	for line := range strings.Lines(plan) {
		if _, rule, ok := strings.Cut(line, " outgoing oifname "); ok {
			output += "\t\toifname " + rule
		}
	}
	output += "\t}\n}\n"
	run("apply")
	if len(changes) != 1 || changes[0] != plan {
		t.Fatal("intact rules were rewritten", changes)
	}
	// the table and its comment survive a flush, the rules do not
	remove := "delete table inet " + table + "\n"
	for _, output = range []string{chains, fmt.Sprintf("table inet %s {\n\tcomment %q\n}\n", table, owner)} {
		changes = nil
		run("apply")
		if len(changes) != 1 || changes[0] != remove+plan {
			t.Fatal("missing rules reported as installed", changes)
		}
	}
	changes = nil
	run("removeRules")
	if len(changes) != 1 || changes[0] != remove {
		t.Fatal(changes)
	}
}
