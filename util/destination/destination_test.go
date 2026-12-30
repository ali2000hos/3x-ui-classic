package destination

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestVariants(t *testing.T) {
	de, nl := ID("de"), ID("nl")
	client := map[string]any{"email": "ali.r", "id": "bd01b06a-f7ce-4a43-8734-ad4c43c442f1", "flow": "xtls-rprx-vision", "exits": []any{de, nl, "x", "../" + de}}
	users := Variants("vless", client)
	if len(users) != 2 || users[0]["email"] != "ali.r/~"+de || users[0]["flow"] != "xtls-rprx-vision" || users[0]["exits"] != nil {
		t.Fatal(users)
	}
	first, second := users[0]["id"].(string), users[1]["id"].(string)
	if uuid.Validate(first) != nil || first == second || first == client["id"] || first != Secret("vless", client["id"].(string), de) {
		t.Fatal("credentials must be valid, distinct and stable:", first, second)
	}
	if client["email"] != "ali.r" {
		t.Fatal("the client itself changed")
	}
	if Secret("vless", "another", de) == first {
		t.Fatal("a new credential of the client must end the old links")
	}
	client["reverse"] = map[string]any{"tag": "portal"}
	if Variants("vless", client) != nil || Variants("shadowsocks", map[string]any{"email": "a", "password": "p", "exits": []any{de}}) != nil {
		t.Fatal("tunnels and unsupported protocols have no destinations")
	}
	for own, ok := range map[string]bool{"AAECAwQFBgcICQoLDA0ODw==": true, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=": true, "AAEC": false} {
		users := Variants("shadowsocks", map[string]any{"email": "a", "password": own, "exits": []any{de}})
		if ok != (len(users) == 1) || ok && len(users[0]["password"].(string)) != len(own) {
			t.Error("a key of the same length, or none:", own, users)
		}
	}
	if !slices.Contains(Seen(), de) || slices.Contains(Seen(), "x") {
		t.Fatal(Seen())
	}
}

func TestSplitAndRules(t *testing.T) {
	de := ID("de")
	Email("ali", de)
	if client, id := Split("ali/~deadbeef"); client != "ali/~deadbeef" || id != "" {
		t.Error("an old client name with a slash is not a destination:", client, id)
	}
	for email, want := range map[string][2]string{
		"ali/~" + de: {"ali", de}, "ali": {"ali", ""}, "old/name": {"old/name", ""}, "old/" + de: {"old/" + de, ""}, "/~" + de: {"/~" + de, ""}, "a/b/~" + de: {"a/b", de},
	} {
		if client, id := Split(email); client != want[0] || id != want[1] {
			t.Error(email, client, id)
		}
	}
	match := func(rule, email string) bool {
		return regexp.MustCompile(strings.TrimPrefix(rule, "regexp:")).MatchString(email)
	}
	if !match(Users, "ali/~"+de) || match(Users, "ali") || match(Users, "ali/20240101") || !match(Rule(de), "ali/~"+de) || match(Rule(de), "ali/~"+ID("nl")) {
		t.Error("exit rules")
	}
	if !match(OfClient("a.b"), "a.b/~"+de) || match(OfClient("a.b"), "axb/~"+de) || match(OfClient("a.b"), "xa.b/~"+de) {
		t.Error("client rules")
	}
}
