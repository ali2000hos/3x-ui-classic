package xray

import "testing"

// Editing a client while the core never started must fail softly, not panic.
func TestAPIWithoutCore(t *testing.T) {
	var p *Process
	api := XrayAPI{}
	if api.Init(p.GetAPIPort()) == nil {
		t.Fatal("port 0 accepted")
	}
	for name, err := range map[string]error{
		"AddInbound": api.AddInbound([]byte(`{}`)),
		"DelInbound": api.DelInbound("x"),
		"AddUser":    api.AddUser("vless", "x", map[string]any{"email": "a", "id": "b"}),
		"RemoveUser": api.RemoveUser("x", "a"),
	} {
		if err == nil {
			t.Error(name, "succeeded without a core")
		}
	}
}
