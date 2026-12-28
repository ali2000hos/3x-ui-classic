package localops

import (
	"fmt"
	"os"
	"strings"
)

const authFile = "/etc/nginx/3x-ui-classic.htpasswd"
const landingRoot = "/var/www/3x-ui-classic/"

func siteOptions(b *strings.Builder, r Route, t Target) error {
	if r.BasicAuth {
		if t.Protocol != "panel" {
			return fmt.Errorf("Basic authentication is only supported on panel routes")
		}
		b.WriteString("  auth_basic \"Panel\";\n  auth_basic_user_file " + authFile + ";\n  proxy_set_header Authorization \"\";\n")
	}
	return nil
}

func siteFallback(b *strings.Builder, s Site) {
	if s.LandingPage {
		// Serve a single, administrator-provided static document. No uploads or directory listing.
		fmt.Fprintf(b, " location = / { default_type text/html; root %s%s; try_files /index.html =404; disable_symlinks on; add_header Content-Security-Policy \"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\" always; }\n", landingRoot, s.Domain)
	}
	b.WriteString(" location / { return 404; }\n")
}

func checkSiteAssets(p Policy) error {
	for _, s := range p.Sites {
		if !ValidHost(s.Domain) {
			return fmt.Errorf("invalid hostname")
		}
		if s.LandingPage {
			if err := checkAsset(landingRoot+s.Domain+"/index.html", false); err != nil {
				return err
			}
		}
		for _, r := range s.Routes {
			if r.BasicAuth {
				if err := checkAsset(authFile, true); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func checkAsset(path string, private bool) error {
	f, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !f.Mode().IsRegular() || f.Size() == 0 || f.Mode().Perm()&0022 != 0 || private && f.Mode().Perm()&0007 != 0 {
		return fmt.Errorf("expected a nonempty regular file with safe permissions: %s", path)
	}
	return nil
}
