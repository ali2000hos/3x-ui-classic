package coremgr

import (
	"os"
	"strings"
	"testing"
)

func TestSystemTor(t *testing.T) {
	i := Instance{Kind: "tor", Version: "system", Port: 19053, Options: map[string]string{"exitCountry": "DE"}}
	s, e := prepareTor(i, t.TempDir(), "")
	if e != nil {
		t.Fatal(e)
	}
	cmd := strings.Join(s.Args, " ")
	if !strings.Contains(cmd, "127.0.0.1:19053") || !strings.Contains(cmd, "--ExitNodes {de}") {
		t.Fatal(cmd)
	}
	if os.Getenv("XUI_TOR_OFFLINE_TEST") == "1" {
		if e = s.Check(); e != nil {
			t.Fatal(e)
		}
	}
	i.Options["exitCountry"] = "us --ControlPort 1"
	if validateTor(i) == nil {
		t.Fatal("invalid options accepted")
	}
}
