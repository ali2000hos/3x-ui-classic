package coremgr

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Isolate rules to the saved endpoints and an exclusively created table.
// PaqX's global cleanup and router startup scripts do not run on the host.
func paqetRules(i Instance) (table, owner, plan string) {
	o := i.Options
	ip := netip.MustParseAddr(o["localIP"])
	family := "ip"
	if ip.Is6() {
		family = "ip6"
	}
	in := fmt.Sprintf("iifname %q %s daddr %s", o["interface"], family, ip)
	out := fmt.Sprintf("oifname %q %s saddr %s", o["interface"], family, ip)
	if paqetClient(i) {
		p := netip.MustParseAddrPort(o["peer"])
		in += fmt.Sprintf(" %s saddr %s tcp sport %d", family, p.Addr(), p.Port())
		out += fmt.Sprintf(" %s daddr %s tcp dport %d", family, p.Addr(), p.Port())
	} else {
		in += fmt.Sprintf(" tcp dport %d", i.Port)
		out += fmt.Sprintf(" tcp sport %d", i.Port)
	}
	sig := sha256.Sum256([]byte(i.Name + "|" + in + "|" + out))
	table = fmt.Sprintf("xui_paqet_%x", sig[:10])
	owner = fmt.Sprintf("3x-ui-classic paqet %x", sig[10:])
	plan = fmt.Sprintf("create table inet %s { comment %q; }\n", table, owner) +
		fmt.Sprintf("add chain inet %s incoming { type filter hook prerouting priority -300; }\n", table) +
		fmt.Sprintf("add chain inet %s outgoing { type filter hook output priority -300; }\n", table) +
		fmt.Sprintf("add rule inet %s incoming %s notrack\n", table, in) +
		fmt.Sprintf("add rule inet %s outgoing %s notrack\n", table, out) +
		fmt.Sprintf("add rule inet %s outgoing %s tcp flags & rst == rst drop\n", table, out)
	return
}

type paqetNFT func(string, ...string) ([]byte, error)

func paqetTransaction(i Instance, action string, nft paqetNFT) (string, error) {
	table, owner, plan := paqetRules(i)
	if action == "preview" {
		return "Temporary host rules (nftables). Keep the selected endpoint dedicated to this tunnel. No other firewall policy is changed.\n" + plan, nil
	}
	if action != "apply" && action != "removeRules" {
		return "", errors.New("invalid Paqet operation")
	}
	// Use JSON rather than matching localized nft errors for missing tables.
	b, e := nft("", "-j", "list", "tables")
	if e != nil {
		return "", e
	}
	var status struct {
		Nftables []struct{ Table struct{ Family, Name string } }
	}
	if json.Unmarshal(b, &status) != nil || status.Nftables == nil {
		return "", errors.New("cannot read nftables state")
	}
	exists := false
	for _, item := range status.Nftables {
		if item.Table.Family == "inet" && item.Table.Name == table {
			exists = true
			break
		}
	}
	if exists {
		b, e = nft("", "list", "table", "inet", table)
		if e != nil {
			return "", e
		}
		if !strings.Contains(string(b), fmt.Sprintf("comment %q", owner)) {
			return "", errors.New("refusing foreign nftables table")
		}
		if action == "apply" {
			return "Rules already installed", nil
		}
		plan = "delete table inet " + table + "\n"
	} else if action == "removeRules" {
		return "No managed rules", nil
	}
	if _, e = nft(plan, "-c", "-f", "-"); e != nil {
		return "", e
	}
	if _, e = nft(plan, "-f", "-"); e != nil {
		return "", e
	}
	return "nftables transaction completed", nil
}
func paqetNetwork(i Instance, action string) (string, error) {
	if e := validatePaqet(i); e != nil {
		return "", e
	}
	if action == "preview" {
		return paqetTransaction(i, action, nil)
	}
	if runtime.GOOS != "linux" {
		return "", errors.New("Linux required")
	}
	if action == "apply" {
		if os.Getenv("XUI_PAQET_FIREWALL") != "true" {
			return "", errors.New("managed firewall disabled; requires host opt-in XUI_PAQET_FIREWALL=true")
		}
		if e := paqetHost(i); e != nil {
			return "", e
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return paqetTransaction(i, action, func(input string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "nft", args...)
		cmd.Stdin = strings.NewReader(input)
		out, e := cmd.Output()
		if e != nil {
			return nil, errors.New("nftables check failed: verify nft, privileges and kernel support")
		}
		return out, nil
	})
}
