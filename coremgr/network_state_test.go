package coremgr

import (
	"os"
	"strings"
	"testing"
)

func TestPaqetRuleConsent(t *testing.T) {
	if len(drivers["paqet"].Releases) == 0 {
		t.Skip()
	}
	t.Setenv("XUI_PAQET_FIREWALL", "false")
	m, _ := New(t.TempDir())
	i := Instance{Name: "test", Kind: "paqet", Version: drivers["paqet"].Releases[0].Version, Port: 41111, Options: map[string]string{"role": "server", "localIP": "192.0.2.18", "gatewayMAC": "02:11:22:33:44:55", "interface": "eth0", "key": "my-private-credential"}}
	m.instances[i.Name] = i
	m.jobs[i.Name] = &child{}
	preview, e := m.Action("preview", i)
	if e != nil || strings.Contains(preview, i.Options["key"]) {
		t.Fatal(e)
	}
	stale := i
	stale.Port++
	if _, e = m.Action("apply", stale); e == nil || !strings.Contains(e.Error(), "preview") {
		t.Fatal(e)
	}
	if _, e = m.Action("apply", i); e == nil {
		t.Fatal("no opt-in")
	}
	if m.instances[i.Name].RulesApplied {
		t.Fatal("failed apply locked editing")
	}
	n, e := New(m.root)
	if e != nil || n.instances[i.Name].RulesApplied {
		t.Fatal(e)
	}
	info, e := os.Stat(m.root + "/instances.json")
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("state must be private")
	}
	if _, e = m.Action("delete", i); e != nil {
		t.Fatal(e)
	}
}
