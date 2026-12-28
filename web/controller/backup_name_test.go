package controller

import (
	"testing"
	"time"
)

func TestBackupFilename(t *testing.T) {
	at := time.Date(2026, 12, 28, 9, 5, 7, 0, time.UTC)
	for host, want := range map[string]string{
		"panel.example.com": "x-ui_panel.example.com_2026-12-28_090507.db",
		"[2001:db8::1]":     "x-ui_2001-db8-1_2026-12-28_090507.db",
		"\"; rm\r\n":        "x-ui_rm_2026-12-28_090507.db",
		"":                  "x-ui_2026-12-28_090507.db",
	} {
		if got := backupFilename(host, at); got != want || !isValidFilename(got) {
			t.Error(host, got)
		}
	}
}
