package coremgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Official checksums.txt for each stable go-gost/gost release.
func gostReleases(platform, arch string) []Release {
	if platform != "linux" {
		return nil
	}
	if arch == "arm" {
		arch = "armv5"
	}
	var out []Release
	for _, r := range []struct {
		version string
		sums    map[string]string
	}{
		{"3.3.3", map[string]string{
			"386":     "e7f6c18813cf6a1be78e563affa5e481622f1bd8d5916f3c15c54fed6b857813",
			"amd64":   "f4c1255dc892a7014c0ad6e5f1c3573108f7bea4403f04f21873406ab58aa666",
			"arm64":   "4c704c92df6eeea8a3b08d0de4fd3c44343095a20136b3b6cf334f98d2f174ab",
			"armv5":   "efd9d78f1551557132e6829bfff237c79f6fe51c261e511e308b45ac33fcbc7d",
			"loong64": "0690943d22e582a0ac6b252713a693afd9b07fd81ca74974615e466c12824fa2",
			"riscv64": "71aae74f415b1e303e2582a37a8fdeb3fc7fb45972dbd8d9d85f9a3147373e17",
			"s390x":   "0f0c3db931dfdc7d40596d957fb1cd4becf1e8ce1223086e39521c6b40a761ee",
		}},
		{"3.3.2", map[string]string{
			"386":     "8baa9bae5f475a59e244dfc3038bf5edf1c51f58241fd1951b7af05ea88b9966",
			"amd64":   "162feb43b1c284dbea599cdfe898169931af875233060dedc19432c7a9d18274",
			"arm64":   "10cabc396eb644de1104fd695759444d2a8bf7b83463a8ab8f96174041e5bd18",
			"armv5":   "75b2ddfe6f0fd7748d311c28b442250504185024517de8e322ff63161fc42689",
			"loong64": "42a34e7f4119ce530ccd10d22cae93ab2db0145a9003c9eb1893874a0c470c2a",
			"riscv64": "0a2ec2bc5e483a9f14e03f3635b43df0328c390a2c7958061ac2c3996021d024",
			"s390x":   "1ce4a85ab18fb98462d398a44f12c454d15e0741d60f45fbf22743030c143fb9",
		}},
	} {
		if hash := r.sums[arch]; hash != "" {
			out = append(out, Release{Version: "v" + r.version, SHA256: hash, Files: map[string]string{"gost": "core"}, URL: fmt.Sprintf("https://github.com/go-gost/gost/releases/download/v%s/gost_%s_linux_%s.tar.gz", r.version, r.version, arch)})
		}
	}
	return out
}

var gostFields = []Field{
	{Key: "mode", Label: "Service", Options: []string{"tcp", "udp", "rtcp", "rudp", "reverse", "socks5", "tunnel-server", "tunnel-bind", "tunnel-connect"}},
	{Key: "bind", Label: "Bind IP", Hint: "Defaults to 127.0.0.1. Remote modes and SOCKS5 use 127.0.0.1 only."},
	{Key: "allow", Label: "Allowed source networks", Hint: "Comma-separated CIDRs required for non-loopback listeners."},
	{Key: "targets", Label: "Destinations", Hint: "Up to 32 host:port pairs, comma separated."},
	{Key: "strategy", Label: "Destination selection", Options: []string{"round", "rand", "fifo"}},
	{Key: "host", Label: "Reverse HTTP host", Hint: "Exact DNS name, without port."},
	{Key: "peer", Label: "Peer host:port", Hint: "GOST SOCKS5 BIND or tunnel peer with trusted TLS. For local tunnels use the managed relay at 127.0.0.1:port."},
	{Key: "tunnelID", Label: "Tunnel ID", Hint: "Use the same lowercase UUID for tunnel-bind and tunnel-connect. This identifies the route, not a password."},
	{Key: "liveTargets", Label: "Live target updates", Options: []string{"off", "on"}},
	{Key: "username", Label: "Username"},
	{Key: "password", Label: "Password", Secret: true},
	{Key: "upload", Label: "Service upload (KiB/s)"},
	{Key: "download", Label: "Service download (KiB/s)"},
	{Key: "connections", Label: "Max simultaneous connections", Hint: "Unavailable for local UDP."},
	{Key: "rate", Label: "New connections per second"},
	{Key: "metricsPort", Label: "Local metrics port", Hint: "Optional, loopback only."},
}

func init() {
	Register(Driver{Kind: "gost", Title: "GOST", Notice: "One service per instance. Confirm destination access. Remote binds require an authorized GOST SOCKS5 peer and independent verification at the peer. For reverse TCP create a tunnel-server on loopback, then tunnel-bind with backend targets, then tunnel-connect. Each requires matching credentials.", Fields: gostFields, Releases: gostReleases(runtime.GOOS, runtime.GOARCH), Validate: validateGost, Prepare: prepareGost, Proxy: func(i Instance) bool { return i.Options["mode"] == "socks5" && i.Options["username"] == "" }})
}

func gostRemote(mode string) bool { return mode == "rtcp" || mode == "rudp" || mode == "tunnel-bind" }

func validateGost(i Instance) error {
	_, err := gostConfig(i, false)
	return err
}

func gostConfig(i Instance, preview bool) (map[string]any, error) {
	o := i.Options
	mode := o["mode"]
	remote := gostRemote(mode)
	if i.Kind != "gost" || !valid.MatchString(i.Name) || i.Port < 1024 || i.Port > 65535 || !slices.Contains(gostFields[0].Options, mode) {
		return nil, errors.New("invalid GOST name, mode or port")
	}
	for k, v := range o {
		if !slices.ContainsFunc(gostFields, func(f Field) bool { return f.Key == k }) || len(v) > 16384 {
			return nil, errors.New("unknown or oversized GOST setting")
		}
	}
	if err := checkGostTunnel(o); err != nil {
		return nil, err
	}
	relay := mode == "tunnel-server"
	connect := mode == "tunnel-connect"
	ip := dnsHost(o["bind"])
	if !validDNSHost(ip) || ((remote || relay || mode == "socks5") && ip != "127.0.0.1") {
		return nil, errors.New("invalid GOST bind IP")
	}
	bind := net.JoinHostPort(ip, strconv.Itoa(i.Port))
	listener := map[string]any{"type": mode}
	handler := map[string]any{"type": mode}
	svc := map[string]any{"name": i.Name, "addr": bind, "handler": handler, "listener": listener}
	cfg := map[string]any{"services": []any{svc}}
	if o["allow"] != "" {
		if remote {
			return nil, errors.New("configure access at the remote peer")
		}
		rules := strings.Split(o["allow"], ",")
		if len(rules) > 64 {
			return nil, errors.New("up to 64 source CIDRs")
		}
		for n, s := range rules {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Addr().Is4() != (net.ParseIP(ip).To4() != nil) {
				return nil, errors.New("invalid GOST source CIDR or IP family")
			}
			rules[n] = prefix.String()
		}
		svc["admission"] = "allowed"
		cfg["admissions"] = []any{map[string]any{"name": "allowed", "whitelist": true, "matchers": rules}}
	} else if !net.ParseIP(ip).IsLoopback() {
		return nil, errors.New("non-loopback GOST requires an allow list")
	}
	if mode == "reverse" {
		if !dnsName(o["host"]) {
			return nil, errors.New("GOST reverse requires an HTTP host name")
		}
		listener["type"] = "tcp"
		handler["type"] = "tcp"
		handler["metadata"] = map[string]any{"sniffing": true}
	} else if o["host"] != "" {
		return nil, errors.New("host requires reverse mode")
	}
	if mode == "tunnel-bind" {
		listener["type"] = "rtcp"
		handler["type"] = "rtcp"
	}
	if mode == "socks5" || relay || connect {
		if relay {
			handler["type"] = "tunnel"
			handler["metadata"] = map[string]any{"tunnel.direct": true}
		}
		if connect {
			handler["type"] = "tcp"
			// Direct Tunnel ID routing uses the registered backend rather than a local dial target.
			svc["forwarder"] = map[string]any{"nodes": []any{map[string]any{"name": "tunnel", "addr": "127.0.0.1:0"}}}
		}
		listener["type"] = "tcp"
		if o["targets"] != "" {
			return nil, errors.New("fixed targets are only configured on the forwarding service")
		}
	} else {
		strategy := o["strategy"]
		if strategy == "" {
			strategy = "round"
		}
		if strategy != "round" && strategy != "rand" && strategy != "fifo" {
			return nil, errors.New("invalid GOST selector")
		}
		targets := strings.Split(o["targets"], ",")
		peer, _, _ := net.SplitHostPort(o["peer"])
		localBind := !remote || net.ParseIP(peer).IsLoopback()
		if len(targets) > 32 {
			return nil, errors.New("up to 32 GOST targets")
		}
		var nodes []any
		seen := map[string]bool{}
		for n, target := range targets {
			target = strings.TrimSpace(target)
			if !validPaqetTarget(target) {
				return nil, fmt.Errorf("invalid or duplicate GOST target %d", n+1)
			}
			host, port, _ := net.SplitHostPort(target)
			host = strings.TrimSuffix(strings.ToLower(host), ".")
			if parsed, err := netip.ParseAddr(host); err == nil {
				host = parsed.String()
			}
			key := net.JoinHostPort(host, port)
			if seen[key] {
				return nil, fmt.Errorf("duplicate GOST target %d", n+1)
			}
			seen[key] = true
			local := net.ParseIP(host).IsLoopback() || host == "localhost"
			self := net.ParseIP(ip).Equal(net.ParseIP(host)) || host == "localhost" && net.ParseIP(ip).IsLoopback()
			if localBind && self && port == strconv.Itoa(i.Port) || local && port == o["metricsPort"] {
				return nil, errors.New("GOST target conflicts with listener or metrics")
			}
			node := map[string]any{"name": fmt.Sprintf("target-%d", n), "addr": target}
			if mode == "reverse" {
				node["filter"] = map[string]any{"protocol": "http", "host": o["host"]}
			}
			nodes = append(nodes, node)
		}
		svc["forwarder"] = map[string]any{"nodes": nodes, "selector": map[string]any{"strategy": strategy}}
	}
	if !remote && !connect && o["peer"] != "" {
		return nil, errors.New("peer requires remote mode")
	}
	if remote || relay || connect || o["username"] != "" || o["password"] != "" {
		secret := o["password"]
		if !remote && !relay && !connect && mode != "socks5" || !valid.MatchString(o["username"]) || len(secret) < 8 || len(secret) > 255 || !utf8.ValidString(secret) || strings.ContainsAny(secret, "\x00\r\n") {
			return nil, errors.New("GOST requires a valid username and 8–255 byte password for tunnels, remote forwarding or authenticated SOCKS5")
		}
		if preview {
			secret = "[redacted]"
		}
		auth := map[string]any{"username": o["username"], "password": secret}
		if remote || connect {
			if !validPaqetTarget(o["peer"]) {
				return nil, errors.New("GOST requires a peer address")
			}
			host, peerPort, _ := net.SplitHostPort(o["peer"])
			if net.ParseIP(host).IsLoopback() && (peerPort == o["metricsPort"] || mode != "rudp" && peerPort == strconv.Itoa(i.Port)) {
				return nil, errors.New("GOST peer conflicts with listener or metrics")
			}
			dialer := map[string]any{"type": "tcp"}
			if !net.ParseIP(host).IsLoopback() {
				dialer = map[string]any{"type": "tls", "tls": map[string]any{"serverName": host, "secure": true}}
			}
			connector := map[string]any{"type": "socks5", "auth": auth}
			if gostTunnelClient(mode) {
				connector["type"] = "tunnel"
				connector["metadata"] = map[string]any{"tunnel.id": o["tunnelID"]}
			}
			node := map[string]any{"name": "peer", "addr": o["peer"], "connector": connector, "dialer": dialer}
			if connect {
				handler["chain"] = "remote"
			} else {
				listener["chain"] = "remote"
			}
			cfg["chains"] = []any{map[string]any{"name": "remote", "hops": []any{map[string]any{"name": "bind", "nodes": []any{node}}}}}
		} else {
			handler["auth"] = auth
		}
	}
	if raw := o["metricsPort"]; raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || !dnsNumber(raw, 65535) || p < 1024 || p == i.Port {
			return nil, errors.New("invalid GOST metrics port")
		}
		if preview {
			cfg["metrics"] = map[string]any{"addr": "127.0.0.1:" + raw, "auth": "[redacted]"}
		}
	}
	for _, k := range []string{"upload", "download", "connections", "rate"} {
		if raw := o[k]; raw != "" && !dnsNumber(raw, 1000000) {
			return nil, fmt.Errorf("GOST %s must be 1–1000000 or blank", k)
		}
	}
	add := func(kind, rule string) {
		svc[kind] = "service"
		cfg[kind+"s"] = []any{map[string]any{"name": "service", "limits": []string{"$ " + rule}}}
	}
	if o["upload"] != "" || o["download"] != "" {
		up, _ := strconv.Atoi(o["upload"])
		down, _ := strconv.Atoi(o["download"])
		add("limiter", fmt.Sprintf("%dKiB %dKiB", up, down))
	}
	if o["connections"] != "" {
		if mode == "udp" {
			return nil, errors.New("GOST local UDP does not enforce a concurrent connection cap")
		}
		add("climiter", o["connections"])
	}
	if o["rate"] != "" {
		add("rlimiter", o["rate"])
	}
	if err := validateGostLive(i); err != nil {
		return nil, err
	}
	return cfg, nil
}

// A saved peer password must never follow an edit to a different destination.
func retainGostPassword(i, old Instance) error {
	if i.Options["password"] != "" || old.Options["password"] == "" {
		return nil
	}
	if i.Options["username"] == "" && !gostRemote(i.Options["mode"]) {
		return nil
	}
	if i.Options["peer"] != old.Options["peer"] || i.Options["username"] != old.Options["username"] {
		return errors.New("enter a new GOST password when changing peer or username")
	}
	i.Options["password"] = old.Options["password"]
	return nil
}

func (m *Manager) GostPreview(i Instance) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i.Kind != "gost" {
		return "", errors.New("expected a GOST instance")
	}
	old := m.instances[i.Name]
	if old.Kind != "" && old.Kind != "gost" {
		return "", errors.New("name taken")
	}
	i.Options = maps.Clone(i.Options)
	if err := retainGostPassword(i, old); err != nil {
		return "", err
	}
	if err := m.validate(i); err != nil {
		return "", err
	}
	i.Enabled = old.Enabled
	if err := m.gostTunnelDependencies(i, "edit"); err != nil {
		return "", err
	}
	if c := m.jobs[i.Name]; c == nil || !c.alive() {
		old = Instance{}
	}
	if err := checkGostBinds(i, old); err != nil {
		return "", err
	}
	cfg, err := gostConfig(i, true)
	if err != nil {
		return "", err
	}
	cfg["_impact"] = m.gostImpact(old, i)
	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), err
}

func checkGostBinds(i, old Instance) error {
	if !gostRemote(i.Options["mode"]) {
		udp := i.Options["mode"] == "udp"
		if old.Kind != "gost" || gostRemote(old.Options["mode"]) || dnsHost(i.Options["bind"]) != dnsHost(old.Options["bind"]) || i.Port != old.Port || udp != (old.Options["mode"] == "udp") {
			address := net.JoinHostPort(dnsHost(i.Options["bind"]), strconv.Itoa(i.Port))
			if udp {
				l, e := net.ListenPacket("udp", address)
				if e != nil {
					return errors.New("GOST UDP bind unavailable")
				}
				l.Close()
			} else {
				l, e := net.Listen("tcp", address)
				if e != nil {
					return errors.New("GOST TCP bind unavailable")
				}
				l.Close()
			}
		}
	}
	if p := i.Options["metricsPort"]; p != "" && p != old.Options["metricsPort"] {
		l, e := net.Listen("tcp", "127.0.0.1:"+p)
		if e != nil {
			return errors.New("GOST metrics port unavailable")
		}
		l.Close()
	}
	return nil
}

func prepareGost(i Instance, dir, _ string) (Launch, error) {
	cfg, err := gostConfig(i, false)
	if err != nil {
		return Launch{}, err
	}
	metrics, err := gostMetricsConfig(i)
	if err != nil {
		return Launch{}, err
	}
	if metrics != nil {
		cfg["metrics"] = metrics
	}
	if err := prepareGostLive(i, dir, cfg); err != nil {
		return Launch{}, err
	}
	observer, err := startGostObserver(i, cfg)
	if err != nil {
		return Launch{}, err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		observer.close()
		return Launch{}, err
	}
	path, err := dnsPrivateFile(dir, "gost.json", raw)
	if err != nil {
		observer.close()
		return Launch{}, err
	}
	return Launch{gostObserver: observer, Args: []string{"-C", path}, Check: func() error { return checkGostBinds(i, Instance{}) }}, nil
}
