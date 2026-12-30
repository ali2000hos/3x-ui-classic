package coremgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Paqet forwards via the remote peer. Keep every local listener on loopback,
// even when the target is reachable only from the peer's network.
type paqetForward struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Target   string `json:"target"`
}

func (f paqetForward) address() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(f.Port))
}

var paqetHostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validPaqetTarget(s string) bool {
	host, p, err := net.SplitHostPort(s)
	if err != nil || host == "" || net.JoinHostPort(host, p) != s {
		return false
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 || p != strconv.FormatUint(port, 10) {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && !ip.Is4In6() && (ip.IsGlobalUnicast() || ip.IsLoopback())
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !paqetHostLabel.MatchString(label) {
			return false
		}
	}
	// Reject malformed numeric addresses rather than treating them as DNS names.
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func paqetForwards(i Instance) ([]paqetForward, error) {
	raw := i.Options["forward"]
	if i.Kind != "paqet" || raw == "" {
		return nil, nil
	}
	if len(raw) > 16384 {
		return nil, errors.New("Paqet forwards exceed 16 KiB")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	var rules []paqetForward
	if d.Decode(&rules) != nil || rules == nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a Paqet forward array with protocol, port and target")
	}
	if len(rules) > 32 {
		return nil, errors.New("up to 32 Paqet forwards per instance")
	}
	if len(rules) > 0 && !paqetClient(i) {
		return nil, errors.New("Paqet forwards require the client role")
	}
	seen := map[string]bool{}
	for n, r := range rules {
		switch {
		case r.Protocol != "tcp" && r.Protocol != "udp":
			return nil, fmt.Errorf("forward %d: choose tcp or udp", n+1)
		case r.Port < 1024 || r.Port > 65535 || r.Port == i.Port:
			return nil, fmt.Errorf("forward %d: local port must be 1024–65535 and distinct from SOCKS5", n+1)
		case !validPaqetTarget(r.Target):
			return nil, fmt.Errorf("forward %d: invalid destination host or port", n+1)
		}
		key := r.Protocol + r.address()
		if seen[key] {
			return nil, fmt.Errorf("forward %d: duplicate local listener", n+1)
		}
		seen[key] = true
	}
	return rules, nil
}

// Preserve the manager's exclusive port assignment across instances, including
// stopped instances. Within a Paqet client TCP and UDP may share a forward port.
// InstancePorts lists the ports an instance listens on.
func InstancePorts(i Instance) []int { return instancePorts(i) }

func instancePorts(i Instance) []int {
	ports := []int{i.Port}
	if i.Kind == SingBox {
		for _, raw := range strings.Split(i.Options["apiPort"]+","+i.Options["ports"], ",") {
			if raw != "" {
				p, _ := strconv.Atoi(raw)
				ports = append(ports, p)
			}
		}
		return ports
	}
	if i.Kind == "ipsec" {
		ports = append(ports, 500)
		if useL2TP(i) {
			ports = append(ports, 1701)
		}
	}
	if i.Kind == "trusttunnel-server" || i.Kind == "gost" {
		if port, err := strconv.Atoi(i.Options["metricsPort"]); err == nil && port > 0 {
			ports = append(ports, port)
		}
	}
	rules, _ := paqetForwards(i)
	for _, r := range rules {
		ports = append(ports, r.Port)
	}
	return ports
}

// Check newly requested sockets before stopping an existing process. Retry
// every bind at launch, since saved settings do not reserve OS sockets.
func checkPaqetBinds(i, running Instance) error {
	rules, err := paqetForwards(i)
	if err != nil || len(rules) == 0 {
		return err
	}
	kept := map[string]bool{}
	old, _ := paqetForwards(running)
	for _, r := range old {
		kept[r.Protocol+r.address()] = true
	}
	for _, r := range rules {
		if kept[r.Protocol+r.address()] {
			continue
		}
		var listener io.Closer
		if r.Protocol == "tcp" {
			listener, err = net.Listen("tcp4", r.address())
		} else {
			listener, err = net.ListenPacket("udp4", r.address())
		}
		if err != nil {
			return fmt.Errorf("Paqet %s forward port %d unavailable", r.Protocol, r.Port)
		}
		listener.Close()
	}
	return nil
}
