package coremgr

import (
	"errors"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// Linux CLI contract: https://github.com/CluvexStudio/Aether/blob/v2.5.0/aether/src/cli.rs
// Use the upstream SOCKS listeners, never Gozarbin's procd, UCI, TUN or firewall setup.
var aetherModes = []string{"masque-h3", "masque-h2", "wireguard", "psiphon", "warp-over-psiphon", "psiphon-over-warp", "warp-in-warp", "wireguard-in-masque", "masque-in-masque"}
var aetherRegion = regexp.MustCompile("^[A-Za-z]{2}$")

func init() {
	Register(Driver{
		Kind: "aether", Title: "Aether",
		Notice:   "Linux amd64 / arm64 · Local SOCKS5 · v2.4.0 supports Psiphon only here. WARP over Psiphon uses MASQUE H2. Starting a WARP profile can register a Cloudflare device.",
		Releases: aetherReleases(runtime.GOOS, runtime.GOARCH),
		Fields: []Field{
			{Key: "mode", Label: "Mode", Options: aetherModes, Hint: "Default: MASQUE H3. The first service in X-over-Y is the exit."},
			{Key: "country", Label: "Psiphon country", Hint: "Two letters such as DE, or blank for automatic. Only for Psiphon."},
			{Key: "psiphonMode", Label: "Psiphon transport", Options: []string{"auto", "cdn", "direct"}, Hint: "Only for modes with Psiphon."},
			{Key: "family", Label: "WARP IP family", Options: []string{"v4", "v6", "both"}, Hint: "Default: IPv4. Ignored for Psiphon alone."},
		},
		Validate: validateAether, Prepare: prepareAether, Proxy: func(Instance) bool { return true },
	})
}

// SHA-256 digests of the full musl release archives, from GitHub release assets.
// Use one libc-independent format on Debian, Alpine and Linux containers.
func aetherReleases(osName, arch string) []Release {
	if osName != "linux" {
		return nil
	}
	var name, v25, v24 string
	switch arch {
	case "amd64":
		name = "aether-linux-x86_64-musl.tar.gz"
		v25 = "83e4461c42ce063cfa89e0c3ba4bebfbd9509fae539ca9b234c32bc3a574d465"
		v24 = "44763e765050806b91d10ee2e1a662eac61fd8251f133c3ac241ca3bd80fac4d"
	case "arm64":
		name = "aether-linux-aarch64-musl.tar.gz"
		v25 = "9641ad3fb918a67c0417ea4d64e352d348372f11027e84ebb4e17dc8e02c92f8"
		v24 = "728d1433f08fb3155ebc042299a17fc0ee1afb8ec59f87616991da0f5a24afac"
	default:
		return nil
	}
	release := func(version, sha string) Release {
		files := map[string]string{"aether": "core", "pt/psiphon-tunnel-core": "pt/psiphon-tunnel-core"}
		for _, notice := range []string{"aether-LICENSE.txt", "THIRD-PARTY-NOTICES.txt", "psiphon-tunnel-core-LICENSE.txt", "psiphon-tunnel-core-THIRD-PARTY-NOTICES.txt"} {
			file := "LICENSES/" + notice
			files[file] = file
		}
		return Release{Version: version, URL: "https://github.com/CluvexStudio/Aether/releases/download/" + version + "/" + name, SHA256: sha, Files: files}
	}
	return []Release{release("v2.5.0", v25), release("v2.4.0", v24)}
}

func validateAether(i Instance) error {
	// In 2.4 --tls-verify pins MASQUE only. Require 2.5 for authenticated
	// API and DoH connections; Psiphon alone does not provision WARP.
	if i.Version == "v2.4.0" && i.Options["mode"] != "psiphon" {
		return errors.New("Aether v2.4.0 supports Psiphon only here; WARP needs v2.5.0 for TLS verification")
	}
	for k, v := range i.Options {
		switch k {
		case "mode":
			if v != "" && !slices.Contains(aetherModes, v) {
				return errors.New("unknown Aether mode")
			}
		case "psiphonMode":
			switch v {
			case "", "auto", "cdn", "direct":
			default:
				return errors.New("invalid Psiphon transport")
			}
		case "country":
			if v != "" && !aetherRegion.MatchString(v) {
				return errors.New("use a two-letter Psiphon country code or leave it blank")
			}
		case "family":
			switch v {
			case "", "v4", "v6", "both":
			default:
				return errors.New("invalid WARP IP family")
			}
		default:
			return errors.New("unknown Aether option")
		}
	}
	return nil
}

func prepareAether(i Instance, dir, bin string) (Launch, error) {
	if err := validateAether(i); err != nil {
		return Launch{}, err
	}
	mode := i.Options["mode"]
	// The user-facing SOCKS socket depends on the chain direction. Port 0 on the
	// internal listener asks the kernel for an unused port for each instance.
	const ephemeral = "127.0.0.1:0"
	bind, psi := addr(i), ephemeral
	if mode == "psiphon-over-warp" {
		bind, psi = ephemeral, addr(i)
	}
	args := []string{"--bind", bind, "--config", filepath.Join(dir, "aether.toml"), "--tls-verify", "--log-level", "warn"}
	switch mode {
	case "", "masque-h3":
		args = append(args, "--masque", "--h3")
	case "masque-h2":
		args = append(args, "--masque", "--h2")
	case "wireguard":
		args = append(args, "--wg")
	case "warp-in-warp":
		args = append(args, "--gool-classic")
	case "wireguard-in-masque":
		args = append(args, "--gool", "--h3")
	case "masque-in-masque":
		args = append(args, "--mim", "--h3")
	case "psiphon":
		args = append(args, "--psiphon-only")
	case "psiphon-over-warp":
		args = append(args, "--masque", "--h3", "--psiphon", "--psiphon-bind", psi)
	case "warp-over-psiphon":
		args = append(args, "--masque", "--h2", "--psiphon-reverse", "--psiphon-bind", psi)
	}
	if mode != "psiphon" {
		args = append(args, "--quick-reconnect")
		if family := i.Options["family"]; family != "" {
			args = append(args, "--ip", family)
		}
	}
	if strings.Contains(mode, "psiphon") {
		args = append(args, "--psiphon-bin", filepath.Join(bin, "pt", "psiphon-tunnel-core"), "--psiphon-dir", filepath.Join(dir, "psiphon"))
		if region := i.Options["country"]; region != "" {
			args = append(args, "--psiphon-region", strings.ToUpper(region))
		}
		if shape := i.Options["psiphonMode"]; shape != "" {
			args = append(args, "--psiphon-mode", shape)
		}
	}
	return Launch{Args: args}, nil
}
