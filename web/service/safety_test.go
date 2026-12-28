package service

import (
	"strings"
	"testing"
)

func TestConfineLogPaths(t *testing.T) {
	got := string(confineLogPaths([]byte(`{"access":"/etc/passwd","Error":"../x.log","loglevel":"warning","dnsLog":false}`)))
	if strings.Contains(got, "/etc/") || strings.Contains(got, "..") || !strings.Contains(got, `"loglevel":"warning"`) {
		t.Error(got)
	}
	if got := string(confineLogPaths([]byte(`{"access":"none"}`))); got != `{"access":"none"}` {
		t.Error(got)
	}
}

func TestCheckClientName(t *testing.T) {
	for _, bad := range []string{"a b", "a/b", "a\\b", "a\n"} {
		if checkClientName("email", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := checkClientName("email", "ali-1@ex.com"); err != nil {
		t.Error(err)
	}
}
