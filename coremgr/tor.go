package coremgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/text/language"
)

const torPath = "/usr/bin/tor"

func init() {
	Register(Driver{Kind: "tor", Title: "Tor", Notice: "Linux system package /usr/bin/tor. Each instance has its own private client directory. The system service stays unchanged.", Releases: []Release{{Version: "system"}}, Fields: []Field{
		{Key: "exitCountry", Label: "Exit country", Hint: "Enter a two-letter code, XX to pick once at random, or leave blank for automatic selection. Availability varies."},
	}, Validate: validateTor, Proxy: func(Instance) bool { return true }, Prepare: prepareTor})
}
func validateTor(i Instance) error {
	for k, v := range i.Options {
		if k != "exitCountry" || v != "" && !aetherRegion.MatchString(v) {
			return errors.New("expected a two-letter Tor exit country or blank")
		}
	}
	return nil
}

// Keep loading older instance files with unknown two-letter codes. Validate
// on edits and launch so an invalid exit cannot disable other managed cores.
func checkTorCountry(code string) error {
	if code == "" {
		return nil
	}
	region, err := language.ParseRegion(code)
	if err != nil || !region.IsCountry() || !aetherRegion.MatchString(code) || region.String() != strings.ToUpper(code) {
		return errors.New("choose a valid two-letter Tor exit country or leave blank")
	}
	return nil
}
func installedTor() error {
	st, e := os.Stat(torPath)
	if runtime.GOOS != "linux" || e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0111 == 0 {
		return errors.New("install the operating system Tor package first (/usr/bin/tor)")
	}
	return nil
}
func prepareTor(i Instance, dir, _ string) (Launch, error) {
	if e := validateTor(i); e != nil {
		return Launch{}, e
	}
	if e := checkTorCountry(i.Options["exitCountry"]); e != nil {
		return Launch{}, e
	}
	rc := filepath.Join(dir, "client.torrc")
	f, e := os.CreateTemp(dir, ".torrc-")
	if e != nil {
		return Launch{}, e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString("# Managed client; arguments supplied by the panel.\n")
	ce := f.Close()
	if e != nil {
		return Launch{}, e
	}
	if ce != nil {
		return Launch{}, ce
	}
	if e = os.Rename(f.Name(), rc); e != nil {
		return Launch{}, e
	}
	args := []string{"--defaults-torrc", rc, "-f", rc, "--DataDirectory", filepath.Join(dir, "tor"), "--ClientOnly", "1", "--SocksPort", addr(i), "--ControlPort", "0", "--RunAsDaemon", "0", "--Log", "warn stdout"}
	if code := i.Options["exitCountry"]; code != "" {
		args = append(args, "--ExitNodes", "{"+strings.ToLower(code)+"}", "--StrictNodes", "1", "--GeoIPFile", "/usr/share/tor/geoip", "--GeoIPv6File", "/usr/share/tor/geoip6")
	}
	return Launch{Args: args, Check: func() error {
		if i.Options["exitCountry"] != "" {
			for _, name := range []string{"geoip", "geoip6"} {
				if _, e := os.Stat("/usr/share/tor/" + name); e != nil {
					return errors.New("Tor GeoIP data required for country selection")
				}
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, torPath, append(args, "--verify-config")...)
		cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("Tor configuration check failed: %w", err)
		}
		return nil
	}}, nil
}
