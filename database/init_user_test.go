package database

import "testing"

func TestFirstCredentials(t *testing.T) {
	for name, test := range map[string]struct {
		user, password, wantUser, wantPassword string
		fails                                  bool
	}{
		"unset": {"", "", "admin", "admin", false},
		"both":  {"boss", "long secret", "boss", "long secret", false},
		"half":  {"boss", "", "", "", true},
	} {
		t.Setenv("XUI_INIT_USERNAME", test.user)
		t.Setenv("XUI_INIT_PASSWORD", test.password)
		user, password, err := firstCredentials()
		if user != test.wantUser || password != test.wantPassword || (err != nil) != test.fails {
			t.Error(name, user, password, err)
		}
	}
}
