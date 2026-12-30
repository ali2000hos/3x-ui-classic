package coremgr

import (
	"errors"
	"fmt"
	"github.com/goccy/go-yaml"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// Reading the pinned release's internal/conf is important: PaqX's older
// templates put conn under kcp, but Paqet reads transport.conn.
var paqetModes = []string{"fast", "normal", "fast2", "fast3"}

func paqetReleases(arch string) []Release {
	hashes := map[string][]string{
		"amd64": {"4f2f69e0493746726598485ef18df43372470a1514f8021594137e522f0f4fc7", "9dd448d1fbd2a4d541db8adb90a9eea8696b6ebfb8cbd930cf773711a3132ba4"},
		"arm64": {"be5c7b35a0a93832063e1dc7fddeb76d4597fb9de76abdfdf7b8574b775e3885", "1b4caf4952259e6430a1e3c19add7927057d635c7bec547e2f8d3776a695f15b"},
	}
	var out []Release
	for index, sum := range hashes[arch] {
		v := []string{"v1.0.0-alpha.21", "v1.0.0-alpha.20"}[index]
		out = append(out, Release{Version: v, URL: "https://github.com/hanselime/paqet/releases/download/" + v + "/paqet-linux-" + arch + "-" + v + ".tar.gz", SHA256: sum, Files: map[string]string{"paqet_linux_" + arch: "core"}})
	}
	return out
}
func init() {
	Register(Driver{Kind: "paqet", Title: "Paqet", Notice: "Linux · experimental · requires NET_RAW and AF_PACKET. Port = local SOCKS5 (client) or dedicated tunnel port (server). Verify host firewall separately.", Releases: paqetReleases(runtime.GOARCH),
		Fields: []Field{
			{Key: "role", Label: "Role", Options: []string{"client", "server"}},
			{Key: "interface", Label: "Interface", Hint: "eth0"},
			{Key: "localIP", Label: "Interface IP", Hint: "IPv4 or IPv6, no port"},
			{Key: "gatewayMAC", Label: "Gateway MAC", Hint: "02:11:22:33:44:55"},
			{Key: "peer", Label: "Server (client only)", Hint: "IP:port or [IPv6]:port"},
			{Key: "forward", Label: "Local port forwarding (client only)", Hint: "TCP/UDP on 127.0.0.1"},
			{Key: "key", Label: "Shared key", Secret: true, Hint: "16–256 bytes; use a random shared secret"},
			{Key: "mode", Label: "KCP mode", Options: paqetModes},
			{Key: "conn", Label: "Connections", Hint: "1–256 (default 1)"},
			{Key: "mtu", Label: "KCP MTU", Hint: "576–1500 (default 1350)"},
			{Key: "rcvwnd", Label: "KCP receive window", Hint: "1–32768 (optional)"},
			{Key: "sndwnd", Label: "KCP send window", Hint: "1–32768 (optional)"},
		}, Validate: validatePaqet, Prepare: preparePaqet, Proxy: paqetClient, Network: paqetNetwork})
}

func paqetClient(i Instance) bool { return i.Options["role"] == "client" }

var paqetIface = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")

func validatePaqet(i Instance) error {
	o := i.Options
	if !paqetClient(i) && o["role"] != "server" {
		return errors.New("select client or server")
	}
	if !paqetIface.MatchString(o["interface"]) {
		return errors.New("invalid Linux interface")
	}
	ip, e := netip.ParseAddr(o["localIP"])
	if e != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return errors.New("expected local unicast IPv4 or IPv6")
	}
	mac, e := net.ParseMAC(o["gatewayMAC"])
	if e != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return errors.New("invalid gateway MAC")
	}
	if paqetClient(i) {
		peer, e := netip.ParseAddrPort(o["peer"])
		if e != nil || peer.Port() == 0 || peer.Addr().BitLen() != ip.BitLen() || !peer.Addr().IsGlobalUnicast() || peer.Addr().Is4In6() || peer.Addr() == ip || peer.Addr().Zone() != "" {
			return errors.New("server must be a different IP in the same address family with port")
		}
	} else if o["peer"] != "" {
		return errors.New("leave server address empty in server mode")
	}
	k := o["key"]
	if len(k) < 16 || len(k) > 256 || strings.TrimSpace(k) != k || strings.ContainsAny(k, "\r\n\x00") {
		return errors.New("shared key must be 16–256 bytes on one line")
	}
	if mode := o["mode"]; mode != "" && !slices.Contains(paqetModes, mode) {
		return errors.New("unknown KCP mode")
	}
	for key, bounds := range map[string][2]int{"mtu": {576, 1500}, "conn": {1, 256}, "rcvwnd": {1, 32768}, "sndwnd": {1, 32768}} {
		if s := o[key]; s != "" {
			n, e := strconv.Atoi(s)
			if e != nil || n < bounds[0] || n > bounds[1] {
				return fmt.Errorf("invalid %s (%d–%d)", key, bounds[0], bounds[1])
			}
		}
	}
	_, err := paqetForwards(i)
	return err
}
func paqetHost(i Instance) error {
	nic, e := net.InterfaceByName(i.Options["interface"])
	if e != nil || nic.Flags&net.FlagUp == 0 {
		return errors.New("Paqet interface missing or down")
	}
	addrs, e := nic.Addrs()
	if e != nil {
		return e
	}
	ip := netip.MustParseAddr(i.Options["localIP"])
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr() == ip {
			if !paqetClient(i) {
				l, e := net.Listen("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(i.Port)))
				if e != nil {
					return errors.New("dedicated Paqet server port unavailable")
				}
				l.Close()
			}
			return nil
		}
	}
	return errors.New("Paqet local address not assigned to interface")
}
func preparePaqet(i Instance, dir, _ string) (Launch, error) {
	if e := validatePaqet(i); e != nil {
		return Launch{}, e
	}
	o := i.Options
	ip := netip.MustParseAddr(o["localIP"])
	family := "ipv4"
	if ip.Is6() {
		family = "ipv6"
	}
	localPort := i.Port
	cfg := map[string]any{"role": o["role"], "log": map[string]string{"level": "warn"}}
	if paqetClient(i) {
		localPort = 0
		cfg["socks5"] = []map[string]string{{"listen": addr(i)}}
		cfg["server"] = map[string]string{"addr": o["peer"]}
		rules, _ := paqetForwards(i) // already validated above
		if len(rules) > 0 {
			forward := make([]map[string]string, 0, len(rules))
			for _, r := range rules {
				forward = append(forward, map[string]string{"listen": r.address(), "target": r.Target, "protocol": r.Protocol})
			}
			cfg["forward"] = forward
		}
	} else {
		cfg["listen"] = map[string]string{"addr": ":" + strconv.Itoa(i.Port)}
	}
	mac, _ := net.ParseMAC(o["gatewayMAC"])
	cfg["network"] = map[string]any{"interface": o["interface"], family: map[string]string{"addr": net.JoinHostPort(ip.String(), strconv.Itoa(localPort)), "router_mac": mac.String()}}
	kcp := map[string]any{"key": o["key"]}
	tr := map[string]any{"protocol": "kcp", "kcp": kcp}
	if o["mode"] != "" {
		kcp["mode"] = o["mode"]
	}
	if v, _ := strconv.Atoi(o["conn"]); v > 0 {
		tr["conn"] = v
	}
	for _, field := range []string{"mtu", "rcvwnd", "sndwnd"} {
		if v, _ := strconv.Atoi(o[field]); v > 0 {
			kcp[field] = v
		}
	}
	cfg["transport"] = tr
	b, e := yaml.Marshal(cfg)
	if e != nil {
		return Launch{}, errors.New("cannot encode Paqet settings")
	}
	f, e := os.CreateTemp(dir, ".paqet-")
	if e != nil {
		return Launch{}, e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	ce := f.Close()
	if e != nil {
		return Launch{}, e
	}
	if ce != nil {
		return Launch{}, ce
	}
	p := filepath.Join(dir, "paqet.yaml")
	if e = os.Rename(f.Name(), p); e != nil {
		return Launch{}, e
	}
	return Launch{Args: []string{"run", "-c", p}, Check: func() error {
		if err := checkPaqetBinds(i, Instance{}); err != nil {
			return err
		}
		return paqetHost(i)
	}}, nil
}
