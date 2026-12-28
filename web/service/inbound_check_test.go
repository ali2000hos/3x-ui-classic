package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestInboundLoads(t *testing.T) {
	// a stand-in core that refuses any config mentioning "broken"
	binary := filepath.Join(t.TempDir(), "xray")
	script := "#!/bin/sh\nif grep -q broken \"$4\"; then exit 23; fi\n"
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	good := &model.Inbound{Tag: "a", Protocol: "vless", Settings: `{"clients":[]}`}
	bad := &model.Inbound{Tag: "broken", Protocol: "vless", Settings: `{"clients":[]}`}
	if err := inboundLoads(binary, `{}`, nil, good); err != nil {
		t.Error(err)
	}
	if inboundLoads(binary, `{}`, nil, bad) == nil || inboundLoads(binary, `{}`, good, bad) == nil {
		t.Error("a refused inbound was accepted")
	}
	if err := inboundLoads(binary, `{}`, bad, bad); err != nil {
		t.Error("an inbound refused before must stay editable:", err)
	}
	if err := inboundLoads(binary, `{"log":{"loglevel":"broken"}}`, nil, good); err != nil {
		t.Error("the template's fault was blamed on the inbound:", err)
	}
}
