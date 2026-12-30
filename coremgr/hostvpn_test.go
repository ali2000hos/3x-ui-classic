package coremgr

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func vpnTestSecret() string {
	var b [20]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func vpnExample(kind string) Instance {
	i := Instance{Kind: kind, Name: "test", Port: 1194, Version: "system", Options: map[string]string{"users": "alice:" + vpnTestSecret(), "host": "vpn.example.org"}}
	if kind == "ipsec" {
		i.Options["mode"] = "both"
		i.Options["psk"] = vpnTestSecret()
		i.Port = 4500
	}
	return i
}
func TestHostVPNPrivatePaths(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "private")); err != nil {
		t.Skip("requires symbolic links")
	}
	if vpnWrite(dir, "private/server.pem", []byte("fixture")) == nil {
		t.Fatal("private key redirected by symlink")
	}
	if _, e := os.Stat(filepath.Join(outside, "server.pem")); !os.IsNotExist(e) {
		t.Fatal("unexpected external write")
	}
}

func TestCharonStaleFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "charon.pid")
	write := func(pid int) {
		if e := os.WriteFile(path, []byte(strconv.Itoa(pid)+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	// The second number is alive but belongs to another program.
	for _, pid := range []int{1 << 30, os.Getpid()} {
		write(pid)
		if charonActive(path) {
			t.Fatal("stale pid file blocks IPsec", pid)
		}
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("charon would still refuse this file")
		}
	}
	// A script, because a renamed coreutils program may refuse to run (Ubuntu 26.04).
	if e := os.WriteFile(filepath.Join(dir, "charon"), []byte("#!/bin/sh\nread wait\n"), 0700); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(filepath.Join(dir, "charon"))
	stdin, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	defer stdin.Close()
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	write(cmd.Process.Pid)
	time.Sleep(200 * time.Millisecond)
	if !charonActive(path) {
		t.Fatal("running charon ignored")
	}
	cmd.Process.Kill()
	time.Sleep(200 * time.Millisecond) // not reaped: a zombie, as in a container without an init
	if charonActive(path) {
		t.Fatal("dead charon blocks IPsec")
	}
	cmd.Wait()
	socket := filepath.Join(dir, "charon.vici")
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: socket})
	if e != nil {
		t.Fatal(e)
	}
	l.SetUnlinkOnClose(false)
	if !charonActive(socket) {
		t.Fatal("listening VICI socket ignored")
	}
	l.Close()
	if charonActive(socket) {
		t.Fatal("abandoned VICI socket blocks IPsec")
	}
}

func TestHostVPNInputs(t *testing.T) {
	for _, kind := range []string{"ipsec", "openvpn-server"} {
		i := vpnExample(kind)
		if err := validateHostVPN(i); err != nil {
			t.Fatal(err)
		}
		for _, x := range []struct{ k, v string }{{"host", "127.0.0.1"}, {"host", "test.example\ninclude /tmp/file"}, {"users", "alice:x"}, {"users", i.Options["users"] + "," + i.Options["users"]}, {"users", "../alice:" + vpnTestSecret()}, {"pool", "192.0.2.0/24"}, {"pool", "10.0.0.12/24"}, {"binary", "/bin/sh"}} {
			old, ok := i.Options[x.k]
			i.Options[x.k] = x.v
			if validateHostVPN(i) == nil {
				t.Errorf("%s accepted invalid %s", kind, x.k)
			}
			if ok {
				i.Options[x.k] = old
			} else {
				delete(i.Options, x.k)
			}
		}
		if kind == "ipsec" {
			if !slices.Equal(instancePorts(i), []int{4500, 500, 1701}) {
				t.Error("missing port reservation")
			}
			i.Options["mode"] = "ikev2"
			if !slices.Equal(instancePorts(i), []int{4500, 500}) {
				t.Error("incorrect IKEv2 ports")
			}
		}
	}
	rule := "-A INPUT -p udp -m udp --dport 1701 -m policy --dir in --pol none -j DROP"
	if !vpnInputGuard("-P INPUT ACCEPT\n"+rule) || vpnInputGuard("-A INPUT -j ACCEPT\n"+rule) || vpnInputGuard("") {
		t.Fatal("missing L2TP guard")
	}
}
func vpnPEMSection(t *testing.T, raw, tag string) []byte {
	t.Helper()
	_, tail, ok := strings.Cut(raw, "<"+tag+">\n")
	if !ok {
		t.Fatal("missing section", tag)
	}
	value, _, ok := strings.Cut(tail, "</"+tag+">")
	if !ok {
		t.Fatal("unclosed section", tag)
	}
	return []byte(value)
}
func TestOpenVPNTransport(t *testing.T) {
	i := vpnExample("openvpn-server")
	i.Options["transport"] = "tcp\nplugin"
	if validateHostVPN(i) == nil {
		t.Fatal("accepted invalid transport")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	i.Port = ln.Addr().(*net.TCPAddr).Port
	i.Options["transport"] = "tcp"
	if checkVPNPorts(i) == nil {
		t.Fatal("did not detect occupied TCP port")
	}
	i.Options["transport"] = "udp"
	if err := checkVPNPorts(i); err != nil {
		t.Fatal(err)
	}
}

func TestHostVPNProfiles(t *testing.T) {
	for _, variant := range []string{"ipsec", "openvpn-server", "openvpn-server-tcp"} {
		kind, tcp := strings.CutSuffix(variant, "-tcp")
		i := vpnExample(kind)
		if tcp {
			i.Options["transport"] = "tcp"
		}
		m, _ := New(t.TempDir())
		dir := filepath.Join(m.root, "data", i.Name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		m.instances[i.Name] = i
		users, _ := vpnUsers(i)
		ca, e := loadVPNCA(dir, true)
		if e != nil {
			t.Fatal(e)
		}
		if kind == "openvpn-server" {
			e = writeOpenVPN(i, dir, ca, users)
		} else {
			e = writeSwan(i, dir, ca, users)
		}
		if e != nil {
			t.Fatal(e)
		}
		if _, e = m.HostVPNProfile(i.Name, "bob"); e == nil {
			t.Error("profile for nonmember")
		}
		raw, e := m.HostVPNProfile(i.Name, "alice")
		if e != nil {
			t.Fatal(e)
		}
		if kind == "openvpn-server" {
			server, err := os.ReadFile(filepath.Join(dir, "server.conf"))
			wantServer, wantClient := "udp4", "udp4"
			if tcp {
				wantServer, wantClient = "tcp4-server", "tcp4-client"
			}
			if err != nil || !strings.Contains(string(server), "\nproto "+wantServer+"\n") || !strings.Contains(raw, "\nproto "+wantClient+"\nremote vpn.example.org 1194\n") {
				t.Fatal("wrong OpenVPN transport", variant, err)
			}
			pair, e := tls.X509KeyPair(vpnPEMSection(t, raw, "cert"), vpnPEMSection(t, raw, "key"))
			if e != nil {
				t.Fatal(e)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(vpnPEMSection(t, raw, "ca")) {
				t.Fatal("missing CA")
			}
			crt, e := x509.ParseCertificate(pair.Certificate[0])
			if e != nil {
				t.Fatal(e)
			}
			if _, e = crt.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
				t.Fatal(e)
			}
			if strings.Contains(raw, users["alice"]) {
				t.Fatal("rotation secret exposed")
			}
			ccd := filepath.Join(dir, "ccd", crt.Subject.CommonName)
			if _, e = os.Stat(ccd); e != nil {
				t.Fatal(e)
			}
			users["alice"] = vpnTestSecret()
			if e = writeOpenVPN(i, dir, ca, users); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(ccd); !os.IsNotExist(e) {
				t.Fatal("revoked client still allowed")
			}
		} else {
			for _, file := range []string{"chap-secrets", "swanctl.conf", "private/server.pem", "issuer.pem"} {
				st, e := os.Stat(filepath.Join(dir, file))
				if e != nil || st.Mode().Perm() != 0600 {
					t.Fatal(file)
				}
			}
			i.Options["mode"] = "ikev2"
			if e = writeSwan(i, dir, ca, users); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(filepath.Join(dir, "chap-secrets")); !os.IsNotExist(e) {
				t.Fatal("obsolete PPP credentials remain")
			}
		}
	}
}
func TestHostVPNCounters(t *testing.T) {
	rows := openVPNRows("CLIENT_LIST\tclient-1\tlocalhost\t\t\t20\t40\tignored\t120\t\t0\t10\n", map[string]string{"client-1": "alice"})
	if len(rows) != 1 || rows[0].Username != "alice" || rows[0].Up != 20 || rows[0].Down != 40 {
		t.Fatal(rows)
	}
	rows = swanRows(`classic-ike: #4, ESTABLISHED, IKEv2, 000_i 000_r
  remote 'id' @ 192.0.2.2[4500] EAP: 'alice' [10.78.0.1]
  tunnel: #7, reqid 4, INSTALLED, TUNNEL, ESP:
    in  123,  45 bytes, 2 packets
    out 456,  95 bytes, 2 packets
classic-l2tp: #5, ESTABLISHED, IKEv1, 000_i 000_r
    in  123,  111 bytes, 2 packets
    out 456,  111 bytes, 2 packets`, map[string]string{"alice": "unused"})
	if len(rows) != 1 || rows[0].ID != "7" || rows[0].Up != 45 || rows[0].Down != 95 {
		t.Fatal(rows)
	}
}

// Reproduce the main package's private supervisor entry point in a test executable.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "hostvpn-run" {
		if e := RunHostVPN(); e != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestHostVPNIsolated(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("CLASSIC_ISOLATED_VPN") != "1" {
		t.Skip("requires disposable isolated Linux network and TUN")
	}
	for _, variant := range []string{"openvpn-server", "openvpn-server-tcp", "ipsec"} {
		kind, tcp := strings.CutSuffix(variant, "-tcp")
		t.Run(variant, func(t *testing.T) {
			root, err := os.MkdirTemp("", "vpn-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			m, _ := New(root)
			defer m.Close()
			i := vpnExample(kind)
			if tcp {
				i.Options["transport"] = "tcp"
			}
			if _, e := m.Action("create", i); e != nil {
				t.Fatal(e)
			}
			if _, e := m.Action("start", i); e != nil {
				t.Fatal(e)
			}
			var r HostVPNReport
			for n := 0; n < 65; n++ {
				time.Sleep(200 * time.Millisecond)
				r, _ = m.HostVPNStatus(i.Name)
				if r.Ready {
					break
				}
			}
			if !r.Ready {
				t.Fatal("not ready", r.Detail)
			}
			if kind == "ipsec" {
				dir := filepath.Join(root, "data", i.Name)
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				raw, err := swanCall(ctx, dir, "--list-conns")
				if err != nil || !strings.Contains(string(raw), "classic-ike:") || !strings.Contains(string(raw), "classic-l2tp:") {
					t.Fatal("missing IPsec connection in VICI")
				}
				if err = exec.CommandContext(ctx, hostPPP, "file", filepath.Join(dir, "options.ppp"), "notty", "dryrun").Run(); err != nil {
					t.Fatal("PPP validation", err)
				}
				if _, err := os.Stat(filepath.Join(dir, "l2tp.pid")); err != nil {
					t.Fatal("xl2tpd unavailable")
				}
			}
			if kind == "openvpn-server" {
				raw, err := m.HostVPNProfile(i.Name, "alice")
				if err != nil {
					t.Fatal(err)
				}
				raw = strings.Replace(raw, "remote vpn.example.org", "remote 127.0.0.1", 1)
				if e := vpnWrite(root, "client.ovpn", []byte(raw)); e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, hostOpenVPN, "--config", root+"/client.ovpn", "--route-noexec", "--ifconfig-noexec")
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { cancel(); cmd.Wait() }()
				for n := 0; n < 70 && len(r.Clients) == 0; n++ {
					time.Sleep(200 * time.Millisecond)
					r, _ = m.HostVPNStatus(i.Name)
				}
				if len(r.Clients) != 1 || r.Clients[0].Username != "alice" || r.Clients[0].Up == 0 || r.Clients[0].Down == 0 {
					t.Fatal("authenticated status unavailable", strconv.Itoa(len(r.Clients)))
				}
			}
			i.Options["users"] = "bob:" + vpnTestSecret()
			if _, e := m.Action("edit", i); e != nil {
				t.Fatal(e)
			}
			if _, e := m.HostVPNProfile(i.Name, "alice"); e == nil {
				t.Fatal("removed user")
			}
			if _, e := m.Action("stop", i); e != nil {
				t.Fatal(e)
			}
		})
	}
}
