package coremgr

import (
	"errors"
	"net"
	"runtime"
	"strconv"
)

const vayDNSVersion = "v0.2.9"

func vayDNSReleases(kind, platform, arch string) []Release {
	if platform != "linux" || (arch != "arm64" && arch != "amd64") {
		return nil
	}
	var releases []Release
	add := func(version, amd64, arm64 string) {
		hash := amd64
		if arch == "arm64" {
			hash = arm64
		}
		releases = append(releases, Release{
			Version: version, SHA256: hash, Raw: true, Files: map[string]string{"core": "core"},
			URL: "https://github.com/net2share/vaydns/releases/download/" + version + "/" + kind + "-linux-" + arch,
		})
	}
	switch kind {
	case "vaydns-server":
		// Earlier servers do not isolate sessions with colliding ClientIDs (upstream #85).
		add(vayDNSVersion, "d2af0e456fe54860ce499c8669821af71a64b8d23290a676302e1adc3c00340b", "701d57458c1ccc5ceeced20d5b36074b76029d676c0b54ef7376c8e14922f026")
	case "vaydns-client":
		add(vayDNSVersion, "fe0fa9ba154db1885de59fe587a47f0d0e0ffc597b3a1c5ef02a0898a7f2b178", "c9c84bb5fcd37d0ec91502f8bbe3b49bd510735e67503ed68867a81f4b9f4a52")
		add("v0.2.8", "3bbf1c35aef328f35e43637d375e1f93358896f5dd0213f1f7a066166b18b716", "1c57a1e0134abbd1adb7de2865adb45cc42801917ff42dfc1082fe8b0e0e24d7")
	}
	return releases
}

func init() {
	for _, role := range []string{"server", "client"} {
		kind := "vaydns-" + role
		fields := dnsFields(role == "server", false)
		Register(Driver{
			Kind: kind, Title: "VayDNS · " + role,
			Fields:   append(fields, Field{Key: "dnsttCompat", Label: "DNSTT compatibility", Options: []string{"false", "true"}, Hint: "Enable for a DNSTT peer. Both VayDNS ends must use the same mode."}),
			Notice:   "UDP transport. Authentication and accounting belong to the protected TCP backend. Readiness only checks the local socket.",
			Releases: vayDNSReleases(kind, runtime.GOOS, runtime.GOARCH),
			Validate: validateVayDNS, Prepare: prepareVayDNS, Ready: dnsSocketReady, Proxy: func(Instance) bool { return false },
		})
	}
}

func validateVayDNS(i Instance) error {
	if i.Kind != "vaydns-client" && i.Kind != "vaydns-server" {
		return errors.New("unknown VayDNS role")
	}
	switch i.Options["dnsttCompat"] {
	case "", "false", "true":
		return validateDNSCore(i)
	default:
		return errors.New("invalid DNSTT compatibility mode")
	}
}

func prepareVayDNS(i Instance, dir, _ string) (Launch, error) {
	if err := validateVayDNS(i); err != nil {
		return Launch{}, err
	}
	o := i.Options
	key, flag, service, local := "publicKey", "-pubkey-file", "-listen", addr(i)
	udp := net.JoinHostPort(dnsHost(o["peer"]), o["peerPort"])
	if i.Kind == "vaydns-server" {
		key, flag, service, local = "privateKey", "-privkey-file", "-upstream", "127.0.0.1:"+o["targetPort"]
		udp = net.JoinHostPort(dnsHost(o["listen"]), strconv.Itoa(i.Port))
	}
	path, err := dnsPrivateFile(dir, "vaydns.key", []byte(o[key]+"\n"))
	if err != nil {
		return Launch{}, err
	}
	args := []string{"-udp", udp, flag, path, "-domain", o["domain"], service, local}
	if o["dnsttCompat"] == "true" {
		args = append(args, "-dnstt-compat")
	}
	return Launch{Args: args, Check: func() error { return dnsBind(i) }}, nil
}
