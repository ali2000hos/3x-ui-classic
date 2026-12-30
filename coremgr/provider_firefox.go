package coremgr

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var firefoxMethods = []string{"firefox-h2", "firefox-h1", "firefox-h3"}

func init() {
	Register(Driver{
		Kind: "firefox", Title: "Firefox VPN · Arman",
		Notice: "Independent Arman client. One account per instance. Local SOCKS5 + HTTP. Transport is preferred and can fall back. Readiness checks only the local SOCKS5 listener.",
		Fields: []Field{
			{Key: "method", Label: "Preferred transport", Options: firefoxMethods},
			{Key: "profile", Label: "Arman OAuth credentials (JSON)", Hint: "Use only your own credentials.json token fields. Remove password. No Firefox sign-in password or browser session.", Secret: true},
			{Key: "country", Label: "Country", Hint: "Two-letter code, fastest, or blank for recommended."},
			{Key: "city", Label: "City label", Hint: "For display only."},
			{Key: "account", Label: "Account label", Hint: "Visible label, never enter a token here."},
		},
		Releases: firefoxReleases(runtime.GOOS, trustArch()),
		Validate: validateFirefox, Prepare: prepareFirefox, Proxy: func(Instance) bool { return true },
	})
}

// GitHub release asset SHA-256. Extract only the console client, never the TUN helper or installer.
func firefoxReleases(platform, arch string) []Release {
	if platform != "linux" {
		return nil
	}
	var out []Release
	for _, r := range []struct {
		version string
		sums    map[string]string
	}{
		{"v1.0.24", map[string]string{
			"amd64": "7ce513a05d0da563f4037ab2d97eb1698a50b9b5ba413278a1e402c37eac9f42",
			"arm64": "ae92ad6fc552595249a4ab1ddb45388730fd65d28df90d38c138454cb0dbf1b3",
			"armv7": "1b640d1bd57f1824c2c4003ef57aa83519ef06d5e50171c4f1daf227e16472ab",
		}},
		{"v1.0.22", map[string]string{
			"amd64": "ddf4baa31a8edb11e0bd571cc8d20a71df7ec7cf8937b0cdde0334bf00e44a48",
			"arm64": "b4aabffee2da3f37b4fd6dada228653e8706d813c463a8323501b1b581e18545",
			"armv7": "6e6b81ce320b11ee7bed4894aa7e4e62ec64daaa48d37469501ebfa9fc11f2be",
		}},
	} {
		if sum := r.sums[arch]; sum != "" {
			name := "arman-vpn-core-linux-" + arch
			out = append(out, Release{Version: r.version, SHA256: sum, URL: "https://github.com/armanlife/arman-vpn-client/releases/download/" + r.version + "/" + name + ".tar.gz", Files: map[string]string{name + "/arman-vpn-core": "core"}})
		}
	}
	return out
}

// Arman core/internal/fxa.SavedTokens. No stored sign-in password or user-provided network settings.
type firefoxTokens struct {
	Access   string    `json:"access_token"`
	Refresh  string    `json:"refresh_token"`
	Scope    string    `json:"scope"`
	Obtained time.Time `json:"obtained_at"`
	Expires  int       `json:"expires_in"`
}

var firefoxToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+={0,2}$`)

func firefoxCredentials(raw string) ([]byte, error) {
	var t firefoxTokens
	if len(raw) > 16384 || !utf8.ValidString(raw) || !providerJSON(raw, &t) ||
		!firefoxToken.MatchString(t.Refresh) || len(t.Refresh) < 16 || len(t.Refresh) > 4096 ||
		t.Access != "" && (!firefoxToken.MatchString(t.Access) || len(t.Access) > 4096 || t.Obtained.IsZero() || t.Expires <= 0) ||
		t.Expires < 0 || t.Expires > 31536000 || len(t.Scope) > 512 || strings.IndexFunc(t.Scope, unicode.IsControl) >= 0 {
		return nil, errors.New("expected Arman OAuth token JSON with refresh_token and no password")
	}
	return json.Marshal(t)
}
func validateFirefox(i Instance) error {
	_, err := firefoxProfile(i)
	return err
}
func firefoxProfile(i Instance) ([]byte, error) {
	o := i.Options
	if i.Port < 1024 || i.Port > 65535 || !slices.Contains(firefoxMethods, o["method"]) {
		return nil, errors.New("invalid Firefox transport or port")
	}
	for k, v := range o {
		switch k {
		case "method", "profile":
		case "country":
			if v != "" && v != "fastest" && !aetherRegion.MatchString(v) {
				return nil, errors.New("invalid Firefox country")
			}
		case "city", "account":
			if len(v) > 96 || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return nil, errors.New("invalid Firefox label")
			}
		default:
			return nil, errors.New("unsupported Firefox setting")
		}
	}
	return firefoxCredentials(o["profile"])
}
func prepareFirefox(i Instance, dir, _ string) (Launch, error) {
	profile, err := firefoxProfile(i)
	if err != nil {
		return Launch{}, err
	}
	base := filepath.Join(dir, "arman")
	const id = "000000000001"
	account := filepath.Join(base, "accounts", id)
	for _, path := range []string{base, filepath.Dir(account), account} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			break
		}
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return Launch{}, errors.New("unsafe Arman account directory")
		}
	}
	// Keep Arman's refreshed credentials on restart and rollback. A new import
	// gets an empty store, so a prior account can never become its fallback.
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(profile))
	marker, err := os.ReadFile(filepath.Join(base, "import.sha256"))
	if err != nil && !os.IsNotExist(err) {
		return Launch{}, err
	}
	if string(marker) != fingerprint {
		if err := os.RemoveAll(base); err != nil {
			return Launch{}, err
		}
		if err := os.MkdirAll(account, 0700); err != nil {
			return Launch{}, err
		}
		record, _ := json.Marshal(map[string]string{"id": id, "status": "ready", "added_at": time.Now().UTC().Format(time.RFC3339)})
		if _, err := dnsPrivateFile(account, "account.json", record); err != nil {
			return Launch{}, err
		}
		if _, err := dnsPrivateFile(account, "credentials.json", profile); err != nil {
			return Launch{}, err
		}
		if _, err := dnsPrivateFile(base, "import.sha256", []byte(fingerprint)); err != nil {
			return Launch{}, err
		}
	} else {
		for _, file := range []string{"account.json", "credentials.json"} {
			info, err := os.Lstat(filepath.Join(account, file))
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
				return Launch{}, errors.New("missing or unsafe Arman account files")
			}
		}
	}
	cfg := map[string]any{
		"version":   2,
		"proxy":     map[string]string{"listen": addr(i), "transport": strings.TrimPrefix(i.Options["method"], "firefox-"), "country": i.Options["country"]},
		"dashboard": map[string]bool{"enabled": false},
		"network":   map[string]bool{"api_relay_enabled": false, "shared_relay_enabled": false},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return Launch{}, err
	}
	if _, err = dnsPrivateFile(base, "config.json", data); err != nil {
		return Launch{}, err
	}
	return Launch{Args: []string{"-plain", "-data-dir", base}}, nil
}

const firefoxCountryURL = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

// Only return selectable country codes. Arman resolves and chooses the proxy
// at runtime, so the control plane never takes a proxy address from the UI.
func ListFirefoxCountries(ctx context.Context, client *http.Client) ([]string, error) {
	raw, err := providerPublicGET(ctx, client, firefoxCountryURL, 1<<20)
	if err != nil {
		return nil, err
	}
	var records struct {
		Data []struct {
			Code            string
			Locked, Deleted bool
			Filter          string `json:"filter_expression"`
			Cities          []struct {
				Servers []struct {
					Hostname    string
					Port        int
					Quarantined bool
				}
			}
		}
	}
	invalid := errors.New("no compatible Firefox countries available")
	if json.Unmarshal(raw, &records) != nil {
		return nil, invalid
	}
	var codes []string
	for _, row := range records.Data {
		if row.Locked || row.Deleted || !aetherRegion.MatchString(row.Code) {
			continue
		}
		// Both pinned Arman versions use Firefox 160.0a1. Only accept the
		// known matching Remote Settings filter, never execute JEXL.
		switch strings.TrimSpace(row.Filter) {
		case "", `env.version|versionCompare("151.0a1") >= 0`:
		default:
			continue
		}
		found := false
		for _, city := range row.Cities {
			for _, s := range city.Servers {
				if !s.Quarantined && dnsName(s.Hostname) && s.Port >= 0 && s.Port <= 65535 {
					found = true
					break
				}
			}
			if found {
				codes = append(codes, strings.ToUpper(row.Code))
				break
			}
		}
	}
	if len(codes) == 0 {
		return nil, invalid
	}
	slices.Sort(codes)
	return slices.Compact(codes), nil
}
