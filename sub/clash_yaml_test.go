package sub

import (
	"strings"
	"testing"

	yaml "github.com/goccy/go-yaml"
)

func TestNumberLikeStringsStayStrings(t *testing.T) {
	proxy := map[string]any{"short-id": "1e5", "password": "08", "sni": "a.example", "alpn": []string{"h2"}}
	quoteNumberLike([]map[string]any{proxy})
	out, err := yaml.Marshal(proxy)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"short-id: '1e5'", "password: '08'", "sni: a.example", "- h2"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
