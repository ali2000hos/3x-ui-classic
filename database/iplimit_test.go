package database

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResetIPLimitsPreservesCustomKeys(t *testing.T) {
	raw := `{"clients":[{"limitIp":12,"totalGB":9007199254740997},{"email":"bob"}],"custom":{"limitIp":42}}`
	out, changed, err := resetIPLimits(raw)
	if err != nil || !changed || !strings.Contains(out, `"limitIp":0`) || !strings.Contains(out, "9007199254740997") || !strings.Contains(out, `"limitIp":42`) {
		t.Fatal(out, err)
	}
	if got, changed, err := resetIPLimits(out); changed || err != nil || got != out {
		t.Fatal("not idempotent")
	}
	if _, changed, err := resetIPLimits("{"); changed || err == nil {
		t.Fatal("malformed settings changed")
	}
}

func TestResetIPLimitsOnlyWhenMissing(t *testing.T) {
	dir := t.TempDir()
	if err := InitDB(filepath.Join(dir, "x.db")); err != nil {
		t.Fatal(err)
	}
	defer CloseDB()
	t.Setenv("PATH", dir)
	exe := filepath.Join(dir, "fail2ban-client")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	const raw = `{"clients":[{"limitIp":12}]}`
	if err := GetDB().Exec("INSERT INTO inbounds (id,settings) VALUES (1,?)", raw).Error; err != nil {
		t.Fatal(err)
	}
	check := func(expected string) {
		t.Helper()
		var settings string
		if err := GetDB().Raw("SELECT settings FROM inbounds WHERE id=1").Row().Scan(&settings); err != nil || settings != expected {
			t.Fatal(settings, err)
		}
	}
	if err := ClearUnenforcedLimits(); err != nil {
		t.Fatal(err)
	}
	check(raw)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if err := GetDB().Exec("INSERT INTO inbounds (id,settings) VALUES (2,'{limitIp')").Error; err != nil {
		t.Fatal(err)
	}
	if err := ClearUnenforcedLimits(); err == nil {
		t.Fatal("expected rollback")
	}
	check(raw)
	if err := GetDB().Exec("DELETE FROM inbounds WHERE id=2").Error; err != nil {
		t.Fatal(err)
	}
	if err := ClearUnenforcedLimits(); err != nil {
		t.Fatal(err)
	}
	check(`{"clients":[{"limitIp":0}]}`)
}
