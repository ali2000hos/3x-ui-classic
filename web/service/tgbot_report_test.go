package service

import (
	"strings"
	"testing"
)

func TestAdminReportIsPagedNotOnePerClient(t *testing.T) {
	blocks := make([]string, 200)
	for i := range blocks {
		blocks[i] = "📧 Email: <user>\r\n🔼 Upload: 1 GB\r\n"
	}
	parts := splitMessage(adminReport(blocks), 2000)
	if len(parts) > 10 {
		t.Error("messages:", len(parts))
	}
	all := strings.Join(parts, "\r\n\r\n")
	if strings.Contains(all, "<") || strings.Count(all, "&lt;user&gt;") != len(blocks) {
		t.Error("a client was lost or left unescaped")
	}
}
