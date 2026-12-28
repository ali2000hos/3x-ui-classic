// Package localops renders single-host routes. Upstream addresses and paths
// come from the panel inventory, never from a port in the incoming URL.
package localops

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type Target struct {
	ID, Label, Path, Protocol, Domain string
	Port                              int
	TLS, Exposed                      bool
}
type Route struct {
	Target                string
	CDN                   bool
	Countries             []string
	BasicAuth, PortPrefix bool
	FilterUA              bool
	BlockedUA             string
}
type Site struct {
	Domain      string
	Routes      []Route
	AutoRenew   bool
	LandingPage bool
	HTTP3       bool
}
type Policy struct {
	IPv6       bool
	Sites      []Site
	Email      string
	RefreshCDN bool
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var safePath = regexp.MustCompile("^/[a-zA-Z0-9._~/-]*$")
var country = regexp.MustCompile("^[A-Z]{2}$")

func ValidHost(h string) bool {
	if len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}
func ValidPath(p string) bool {
	return len(p) <= 512 && safePath.MatchString(p) && !strings.Contains(p, "//") && !strings.Contains(p, "/..") && !strings.Contains(p, "/./") && !strings.HasPrefix(p, "/.well-known/") && !strings.HasPrefix(p, "/__xui_")
}
func ParseRanges(input string, ipv6 bool) ([]string, error) {
	var result []string
	for _, s := range strings.Fields(input) {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Addr().Is6() != ipv6 || p != p.Masked() || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() || p.Addr().Is4In6() || p.Bits() < 8 || len(result) >= 512 {
			return nil, fmt.Errorf("invalid Cloudflare ranges")
		}
		result = append(result, p.String())
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("empty Cloudflare ranges")
	}
	return result, nil
}
func UsesCDN(p Policy) bool {
	for _, s := range p.Sites {
		for _, r := range s.Routes {
			if r.CDN {
				return true
			}
		}
	}
	return false
}
func Fingerprint(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

const maxConfigSize = 8 << 20

const Header = "# Managed by 3X-UI Classic / local sites v1\n"
const ChallengeRoot = "/var/lib/x-ui/acme"
const Challenge = "location ^~ /.well-known/acme-challenge/ { root " + ChallengeRoot + "; try_files $uri =404; }"

func HTTPServer(h string, dual bool) string {
	extra := ""
	if dual {
		extra = " listen [::]:80;"
	}
	return fmt.Sprintf("server {\n listen 80;%s\n server_tokens off;\n server_name %s;\n if ($host != %s) { return 421; }\n %s\n location / { return 308 https://%s$request_uri; }\n}\n", extra, h, h, Challenge, h)
}

// lines a newer renderer added or recomputes; they say nothing about the local services
var rendererOnly = regexp.MustCompile(`(?m)^ *(proxy|grpc)_ssl_verify_depth \d+;\n| add_header X-XUI-Generation [0-9a-f]{64};`)

// sameRoutes reports that two configs differ, at most, by what an upgrade changes.
func sameRoutes(a, b string) bool {
	return rendererOnly.ReplaceAllString(a, "") == rendererOnly.ReplaceAllString(b, "")
}

func Render(p Policy, targets []Target, ranges []string) (string, error) {
	if len(p.Sites) > 64 {
		return "", fmt.Errorf("up to 64 domains")
	}
	var b strings.Builder
	b.WriteString(Header)
	if len(p.Sites) == 0 {
		return b.String(), nil
	}
	b.WriteString("map $http_upgrade $xui_connection { default upgrade; '' close; }\n")
	if UsesCDN(p) {
		if len(ranges) == 0 {
			return "", fmt.Errorf("refresh Cloudflare IPs before applying CDN restrictions")
		}
		if len(ranges) > 1024 {
			return "", fmt.Errorf("too many Cloudflare ranges")
		}
		b.WriteString("geo $realip_remote_addr $xui_edge { default 0;\n")
		for _, s := range ranges {
			prefix, e := netip.ParsePrefix(s)
			if e != nil {
				return "", e
			}
			fmt.Fprintf(&b, " %s 1;\n", prefix)
		}
		b.WriteString("}\n")
	}
	inventory := map[string]Target{}
	for _, t := range targets {
		inventory[t.ID] = t
	}
	seen := map[string]bool{}
	firstQUIC := true
	for _, s := range p.Sites {
		h := s.Domain
		if !ValidHost(h) || seen[h] || len(s.Routes) < 1 || len(s.Routes) > 128 {
			return "", fmt.Errorf("invalid or duplicate domain, or missing routes: %s", h)
		}
		seen[h] = true
		b.WriteString(HTTPServer(h, p.IPv6))
		extra := ""
		if p.IPv6 {
			extra = " listen [::]:443 ssl http2;"
		}
		fmt.Fprintf(&b, "server {\n listen 443 ssl http2;%s\n server_tokens off;\n server_name %s;\n ssl_certificate /etc/letsencrypt/live/%s/fullchain.pem;\n ssl_certificate_key /etc/letsencrypt/live/%s/privkey.pem;\n ssl_protocols TLSv1.2 TLSv1.3;\n if ($host != %s) { return 421; }\n if ($ssl_server_name != $host) { return 421; }\n", extra, h, h, h, h)
		if s.HTTP3 {
			options := ""
			if firstQUIC {
				options = " reuseport"
				firstQUIC = false
			}
			fmt.Fprintf(&b, " listen 443 quic%s;\n", options)
			if p.IPv6 {
				fmt.Fprintf(&b, " listen [::]:443 quic%s;\n", options)
			}
			b.WriteString(" http3 on;\n" + advertiseH3)
		}
		fmt.Fprintf(&b, " location = /__xui_check { allow 127.0.0.1; deny all; empty_gif; add_header X-XUI-Site %s; add_header X-XUI-Generation %s; }\n", h, strings.Repeat("0", 64))
		paths := map[string]bool{}
		rootPrefix := false
		for _, r := range s.Routes {
			t, ok := inventory[r.Target]
			if !ok || t.Port < 1 || t.Port > 65535 || t.Port == 443 || t.Port == 80 || !ValidPath(t.Path) || t.Domain != "" && t.Domain != h {
				return "", fmt.Errorf("unavailable target, domain mismatch or unsafe path: %s", r.Target)
			}
			publicPaths := []string{t.Path}
			if r.PortPrefix {
				if t.Protocol != "subscription" || !strings.HasSuffix(t.Path, "/") {
					return "", fmt.Errorf("port aliases require a subscription directory")
				}
				// Keep the original route for absolute links in the subscription UI.
				publicPaths = append(publicPaths, fmt.Sprintf("/%d%s", t.Port, t.Path))
			}
			for _, path := range publicPaths {
				if paths[path] {
					return "", fmt.Errorf("duplicate path %s on %s", path, h)
				}
				paths[path] = true
			}
			if !r.CDN && len(r.Countries) > 0 {
				return "", fmt.Errorf("country rules require Cloudflare-only access")
			}
			if len(r.Countries) > 250 {
				return "", fmt.Errorf("too many countries")
			}
			for _, code := range r.Countries {
				if !country.MatchString(code) {
					return "", fmt.Errorf("invalid country: %s", code)
				}
			}
			for _, path := range publicPaths {
				// Xray's WebSocket and HTTPUpgrade listeners compare the full URL path.
				op := "^~"
				if t.Protocol == "ws" || t.Protocol == "httpupgrade" {
					op = "="
				}
				if path == "/" && op != "=" {
					rootPrefix = true
				}
				fmt.Fprintf(&b, " location %s %s {\n", op, path)
				if err := siteOptions(&b, r, t); err != nil {
					return "", err
				}
				if r.CDN {
					for _, cidr := range ranges {
						fmt.Fprintf(&b, "  set_real_ip_from %s;\n", cidr)
					}
					b.WriteString("  real_ip_header CF-Connecting-IP;\n  if ($xui_edge = 0) { return 403; }\n")
					if len(r.Countries) > 0 {
						fmt.Fprintf(&b, "  if ($http_cf_ipcountry !~* ^(%s)$) { return 403; }\n", strings.Join(r.Countries, "|"))
					}
				}
				if !slices.Contains([]string{"panel", "subscription", "grpc", "ws", "httpupgrade", "xhttp"}, t.Protocol) {
					return "", fmt.Errorf("invalid local protocol")
				}
				if t.Protocol == "panel" {
					b.WriteString("  client_max_body_size 128m;\n")
				} else if t.Protocol != "subscription" {
					b.WriteString("  client_max_body_size 0;\n  client_body_timeout 1d;\n")
				}
				method, scheme := "proxy", "http"
				if t.Protocol == "grpc" {
					method = "grpc"
					scheme = "grpc"
				} else {
					b.WriteString("  proxy_http_version 1.1;\n  proxy_set_header Upgrade $http_upgrade;\n  proxy_set_header Connection $xui_connection;\n  proxy_buffering off;\n  proxy_request_buffering off;\n")
				}
				if t.TLS {
					scheme += "s"
					fmt.Fprintf(&b, "  %s_ssl_verify on;\n  %s_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n  %s_ssl_server_name on;\n  %s_ssl_name %s;\n  %s_ssl_verify_depth 5;\n", method, method, method, method, h, method)
				}
				for _, kv := range []string{"Host $host", "X-Real-IP $remote_addr", "X-Forwarded-For $remote_addr", "X-Forwarded-Proto https", "X-Forwarded-Host $host", "CF-Connecting-IP \"\"", "CF-IPCountry \"\"", "Forwarded \"\""} {
					fmt.Fprintf(&b, "  %s_set_header %s;\n", method, kv)
				}
				uri := ""
				if path != t.Path {
					// Nginx replaces only the matched prefix, retaining the ID and query.
					uri = t.Path
				}
				fmt.Fprintf(&b, "  %s_socket_keepalive on;\n  %s_read_timeout 1d;\n  %s_send_timeout 3600s;\n  %s_pass %s://127.0.0.1:%d%s;\n }\n", method, method, method, method, scheme, t.Port, uri)
				if b.Len() > maxConfigSize {
					return "", fmt.Errorf("Nginx configuration exceeds 8 MiB")
				}
			}
		}
		if paths["/"] && s.LandingPage {
			return "", fmt.Errorf("landing page conflicts with root path on %s", h)
		}
		if !rootPrefix {
			siteFallback(&b, s)
		}
		b.WriteString("}\n")
	}
	if b.Len() > maxConfigSize {
		return "", fmt.Errorf("Nginx configuration exceeds 8 MiB")
	}
	// Tie reload probes to this rendered configuration, not only to its hostname.
	raw := b.String()
	return strings.ReplaceAll(raw, "add_header X-XUI-Generation "+strings.Repeat("0", 64)+";", "add_header X-XUI-Generation "+Fingerprint(raw)+";"), nil
}
