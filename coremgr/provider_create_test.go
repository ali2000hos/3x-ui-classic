package coremgr

import (
	"errors"
	"fmt"
	"testing"
)

// The cores of inbounds must not use up the limit on saved instances.
func TestProviderCreateLimitSkipsInboundCores(t *testing.T) {
	m := &Manager{root: t.TempDir(), instances: map[string]Instance{}}
	add := func(kind, name string) { m.instances[name] = Instance{Name: name, Kind: kind} }
	for id := range 40 {
		add(SingBox, SingName(id))
		add(ServerKind, ServerName(id))
		add(MieruServer, MieruName(id))
	}
	for n := range maxProfiles - 1 {
		add("gost", fmt.Sprint("mine-", n))
	}
	vpn := Instance{Name: "mullvad", Kind: VPN, Version: "none"}
	if err := m.CheckProviderCreate(vpn); err == nil || err.Error() != "install verified version first" {
		t.Fatalf("63 saved instances: %v", err)
	}
	add("gost", "last")
	if err := m.CheckProviderCreate(vpn); !errors.Is(err, errProfiles) {
		t.Fatalf("64 saved instances: %v", err)
	}
	for want, i := range map[string]Instance{
		"invalid instance name":                          {Name: SingName(1), Kind: VPN},
		"port must be 1024 to 65535, or 0 for automatic": {Name: "mullvad", Kind: VPN, Port: 80},
	} {
		if err := m.CheckProviderCreate(i); err == nil || err.Error() != want {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
