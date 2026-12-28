package service

import (
	"encoding/base64"
	"testing"
)

func TestClientPages(t *testing.T) {
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"ps":"vm name"}`))
	for link, want := range map[string]string{
		"vless://id@host:443?type=tcp#My%20box": "1. My box",
		"trojan://pw@host:443":                  "1. TROJAN",
		vmess:                                   "1. vm name",
	} {
		if got := linkLabel(link, 0); got != want {
			t.Errorf("linkLabel(%q) = %q", link, got)
		}
	}
	if email, index, ok := splitEmailIndex("a b 3"); !ok || email != "a b" || index != 3 {
		t.Fatal(email, index, ok)
	}
	if _, _, ok := splitEmailIndex("mine"); ok {
		t.Fatal("no index")
	}
	if _, ok := guideMessage("guide_../x"); ok {
		t.Fatal("unknown platform")
	}
}
