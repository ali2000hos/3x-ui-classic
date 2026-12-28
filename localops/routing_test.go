package localops

import (
	"fmt"
	"strings"
	"testing"
)

func TestSubscriptionPortPrefix(t *testing.T) {
	p, ts := example()
	ranges := []string{"192.0.2.0/24"}
	p.Sites[0].Routes[3].PortPrefix = true
	config, err := Render(p, ts, ranges)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"location ^~ /sub/ {", "location ^~ /2053/sub/ {", "proxy_pass http://127.0.0.1:2053/sub/;"} {
		if !strings.Contains(config, part) {
			t.Fatalf("missing %s", part)
		}
	}
	if strings.Count(config, "if ($xui_edge = 0)") != 2 || strings.Count(config, "^(DE|NL)$") != 2 {
		t.Fatal("primary and alias must carry identical restrictions")
	}
	p.Sites[0].Routes[0].PortPrefix = true
	if _, err = Render(p, ts, ranges); err == nil {
		t.Fatal("allowed a port alias on the panel")
	}
	p.Sites[0].Routes[0].PortPrefix = false
	ts[1].Path = "/2053/sub/"
	if _, err = Render(p, ts, ranges); err == nil {
		t.Fatal("allowed conflicting alias")
	}
}

func TestBoundedNginxConfig(t *testing.T) {
	var p Policy
	var targets []Target
	var ranges []string
	for i := 0; i < 512; i++ {
		ranges = append(ranges, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	site := Site{}
	for i := 0; i < 128; i++ {
		id := fmt.Sprintf("ws%d", i)
		targets = append(targets, Target{ID: id, Path: "/" + id, Port: 3000 + i, Protocol: "ws"})
		site.Routes = append(site.Routes, Route{Target: id, CDN: true})
	}
	for i := 0; i < 5; i++ {
		site.Domain = fmt.Sprintf("test%d.example.com", i)
		p.Sites = append(p.Sites, site)
	}
	if _, err := Render(p, targets, ranges); err == nil || !strings.Contains(err.Error(), "8 MiB") {
		t.Fatalf("expected size check, got %v", err)
	}
}
