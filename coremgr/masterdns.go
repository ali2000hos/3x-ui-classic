package coremgr

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
)

func masterDNSReleases(kind, platform, arch string) []Release {
	if platform != "linux" || arch != "amd64" && arch != "arm64" {
		return nil
	}
	role := "Client"
	if kind == "masterdns-server" {
		role = "Server"
	} else if kind != "masterdns-client" {
		return nil
	}
	name := "MasterDnsVPN_" + role + "_Linux_" + strings.ToUpper(arch)
	var releases []Release
	for _, pin := range []struct {
		version string
		hashes  map[string]string
	}{
		{"v2026.11.18.210322-7198b45", map[string]string{
			"MasterDnsVPN_Client_Linux_AMD64": "c906c49a49b7e26afbd936c0a9a9c7faea050af78431397dea01db7c5fe68df1",
			"MasterDnsVPN_Client_Linux_ARM64": "a81fd6b5acd3fc7c8be7fd7fb19006ec4b7118f40814808f9417c7943f05b542",
			"MasterDnsVPN_Server_Linux_AMD64": "3ee8168c101ad80a1cd3ef427228f3398c7e6a8a118d411b81eda94c8f8785e6",
			"MasterDnsVPN_Server_Linux_ARM64": "f11d4db086e700edbed4597ab8882ff2e300974bbb22b1bc4b66218ce726f3ee",
		}},
		{"v2026.10.26.100415-5f83ee9", map[string]string{
			"MasterDnsVPN_Client_Linux_AMD64": "8a983ac62407bf933fdb485ba5581b5a7eb3f6d0b114703c3f767502cb9c4d7b",
			"MasterDnsVPN_Client_Linux_ARM64": "600de7f6846ae4fc57688c9e404e39159378e6a68032ab247a079b765f049b41",
			"MasterDnsVPN_Server_Linux_AMD64": "98c23e9f377a15574983afff43067b6cb269244a96f6c26e025ce52f721f6652",
			"MasterDnsVPN_Server_Linux_ARM64": "b4fc3d53c0c0ea24bd952c8a7a31afb22c09c0b47884a150f8949badfcde3526",
		}},
	} {
		releases = append(releases, Release{Version: pin.version, URL: "https://github.com/masterking32/MasterDnsVPN/releases/download/" + pin.version + "/" + name + ".tar.gz", SHA256: pin.hashes[name], Files: map[string]string{name + "_" + pin.version: "core"}})
	}
	return releases
}

func init() {
	for _, role := range []string{"client", "server"} {
		kind := "masterdns-" + role
		fields := []Field{
			{Key: "domain", Label: "DNS name"},
			{Key: "sharedKey", Label: "AES-256-GCM shared key", Secret: true, Hint: "Exactly 32 printable ASCII characters. Use a random key shared only with this peer."},
		}
		if role == "server" {
			fields = append(fields, Field{Key: "listen", Label: "UDP listen IP", Hint: "Default 127.0.0.1. Use a specific interface address."}, Field{Key: "targetPort", Label: "Authenticated TCP backend port", Hint: "127.0.0.1 only."})
		} else {
			fields = append(fields, Field{Key: "peer", Label: "Server IP", Hint: "Default 127.0.0.1."}, Field{Key: "peerPort", Label: "Server UDP port"})
		}
		Register(Driver{Kind: kind, Title: "MasterDnsVPN · " + role, Fields: fields, Notice: "Fixed TCP forwarding only. Match both versions. Require authentication and account for usage on the destination. Readiness checks only the local socket.", Releases: masterDNSReleases(kind, runtime.GOOS, runtime.GOARCH), Validate: validateMasterDNS, Prepare: prepareMasterDNS, Proxy: func(Instance) bool { return false }, Ready: dnsSocketReady})
	}
}

func validateMasterDNS(i Instance) error {
	if i.Kind != "masterdns-server" && i.Kind != "masterdns-client" {
		return errors.New("unknown MasterDnsVPN role")
	}
	if err := validateDNSFields(i); err != nil {
		return err
	}
	key := i.Options["sharedKey"]
	if len(key) != 32 || strings.TrimSpace(key) != key || strings.IndexFunc(key, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
		return errors.New("MasterDnsVPN requires 32 printable ASCII characters without outer spaces")
	}
	return nil
}

func prepareMasterDNS(i Instance, dir, _ string) (Launch, error) {
	if err := validateMasterDNS(i); err != nil {
		return Launch{}, err
	}
	o := i.Options
	spec := Launch{Args: []string{"-config", "master.toml"}, Check: func() error { return dnsBind(i) }}
	config := `PROTOCOL_TYPE = "TCP"
DATA_ENCRYPTION_METHOD = 5
LOG_LEVEL = "WARN"
`
	if i.Kind == "masterdns-server" {
		if _, err := dnsPrivateFile(dir, "shared.key", []byte(o["sharedKey"])); err != nil {
			return Launch{}, err
		}
		spec.Args = append(spec.Args, "-nowait")
		// An empty list re-enables public resolvers. A blank entry fails locally before dialing.
		config += fmt.Sprintf(`DOMAIN = [%q]
UDP_HOST = %q
UDP_PORT = %d
FORWARD_IP = "127.0.0.1"
FORWARD_PORT = %s
ENCRYPTION_KEY_FILE = "shared.key"
DNS_UPSTREAM_SERVERS = [""]
`, o["domain"], dnsHost(o["listen"]), i.Port, o["targetPort"])
	} else {
		if _, err := dnsPrivateFile(dir, "peer", []byte(net.JoinHostPort(dnsHost(o["peer"]), o["peerPort"])+"\n")); err != nil {
			return Launch{}, err
		}
		spec.Args = append(spec.Args, "-resolvers", "peer")
		config += fmt.Sprintf(`DOMAINS = [%q]
LISTEN_IP = "127.0.0.1"
LISTEN_PORT = %d
ENCRYPTION_KEY = %q
LOCAL_DNS_ENABLED = false
AUTO_SAVE_RANKED_RESOLVERS = false
COMPRESSION_MIN_SIZE = 120
`, o["domain"], i.Port, o["sharedKey"])
	}
	_, err := dnsPrivateFile(dir, "master.toml", []byte(config))
	return spec, err
}
