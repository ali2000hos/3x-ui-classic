package sub

import (
	"strings"
	"testing"
)

func TestClientAdvice(t *testing.T) {
	testDB(t)
	e := testEngine(SubOptions{})
	for _, tc := range []struct {
		agent, format, query, want string
		blocked                    bool
	}{
		{"v2rayNG/2.3.15 (Android)", "xray", "", "26.10.31", false},
		{"v2rayN/7.25.6", "sing-box", "", "1.14", false},
		{"Hiddify/5.9.15", "xray", "", "26.11.9", false},
		{"NekoBox/1.4.2", "sing-box", "", "1.12.19", true},
		{"NekoBoxForAndroid/1.4.2", "sing-box", "&version=1.14.1", "Explicit", false},
		{"NekoBox/1.4.2", "report", "", "1.12.19", false},
		{"NekoBox/1.4.2", "zip", "", "1.12.19", false},
		{"NekoBox/1.4.2", "links", "", "unverified", false},
		{"NekoBox/1.4.20", "sing-box", "", "unverified", false},
		{"NekoBox/1.4.2-beta", "sing-box", "", "", false},
		{"Clash-Verge-Rev/v2.6.0", "mihomo", "", "1.19.35", false},
		{"Clash Verge/2.6.0", "mihomo", "", "unverified", false},
		{"FlClash/0.9.7", "mihomo", "", "unverified", false},
		{"Karing/1.2.29.3212", "sing-box", "", "unverified", false},
		{"Shadowrocket/2.2.2", "links", "", "unverified", false},
		{"Streisand/1.0", "links", "", "unverified", false},
		{"Other-NekoBox/1.4.2", "sing-box", "", "", false},
		{"sing-box/1.14.12", "sing-box", "", "", false},
	} {
		w := get(e, "/sub/s?export="+tc.format+tc.query, "User-Agent", tc.agent+" secret")
		advice := w.Header().Get("X-Client-Compatibility")
		blocked := w.Code == 422
		if !blocked && w.Code != 200 {
			t.Errorf("%s %s: unexpected HTTP %d", tc.agent, tc.format, w.Code)
		}
		if blocked != tc.blocked || strings.Contains(advice, "secret") || (tc.want == "") != (advice == "") || !strings.Contains(advice, tc.want) {
			t.Errorf("%s %s: got %q blocked=%t", tc.agent, tc.format, advice, blocked)
		}
	}
}
