package sub

import (
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestRemarkVars(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	v := remarkVars{now: now, values: map[string]string{"EMAIL": "bob"}, stats: xray.ClientTraffic{
		Enable: true, Up: 1 << 30, Total: 4 << 30, ExpiryTime: now.Add(36 * time.Hour).UnixMilli(),
	}}
	for template, want := range map[string]string{
		"{{EMAIL}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}": "bob|📊3.00GB|⏳2",
		"{{STATUS_EMOJI}} {{USAGE_PERCENTAGE}}":      "✅ 25.0％",
		"{{EXPIRE_DATE}} {{JALALI_EXPIRE_DATE}}":     "2030-01-02 1408/10/13",
		"{{NOPE}}|plain {braces}":                    "plain {braces}",
	} {
		if got := v.expand(template); got != want {
			t.Errorf("%s: %q want %q", template, got, want)
		}
	}
	v.stats.Total, v.stats.ExpiryTime = 0, 0
	if got := v.expand("{{EMAIL}}|📊{{TRAFFIC_LEFT}}|⏳{{DAYS_LEFT}}"); got != "bob" {
		t.Errorf("unlimited: %q", got)
	}
}

func TestJalaliDate(t *testing.T) {
	for _, c := range [][6]int{
		{2024, 3, 20, 1403, 1, 1},
		{2025, 3, 20, 1403, 12, 30}, // 1403 is a leap year
		{2025, 3, 21, 1404, 1, 1},
		{2026, 3, 20, 1404, 12, 29},
		{2024, 9, 22, 1403, 7, 1},
	} {
		if y, m, d := jalaliDate(c[0], c[1], c[2]); y != c[3] || m != c[4] || d != c[5] {
			t.Errorf("%v: got %d/%d/%d", c, y, m, d)
		}
	}
}

func TestGenRemarkTemplate(t *testing.T) {
	inbound := &model.Inbound{Remark: "in", Protocol: model.VLESS, StreamSettings: `{"network":"ws","security":"tls"}`}
	s := &SubService{remarkModel: "-ieo"}
	if got := s.genRemark(inbound, "bob", "cdn"); got != "in-bob-cdn" {
		t.Errorf("model: %q", got)
	}
	s.remarkTemplate = "{{INBOUND}} {{HOST}} {{PROTOCOL}}/{{TRANSPORT}}/{{SECURITY}}"
	if got := s.genRemark(inbound, "bob", "cdn"); got != "in cdn VLESS/ws/TLS" {
		t.Errorf("template: %q", got)
	}
}
