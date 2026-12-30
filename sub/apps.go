package sub

import (
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

// Only recognize the leading application. Never echo UA text into response
// headers or archives. Evidence for exact releases is in docs/CLIENT_POLICY.md.
var subscriptionApp = regexp.MustCompile(`(?i)^(v2rayng|v2rayn|hiddify(?:[ -]?next)?|nekobox(?:forandroid)?|karing|shadowrocket|streisand|clash[ -]?verge(?:[ -]?rev)?|flclash)(?:[/ ]v?([0-9]+(?:\.[0-9]+){1,3}))?(?:[ (]|$)`)

func clientAdvice(c *gin.Context, format string) (string, bool) {
	m := subscriptionApp.FindStringSubmatch(c.Request.UserAgent())
	if m == nil {
		return "", false
	}
	app := strings.NewReplacer("-", "", " ", "").Replace(strings.ToLower(m[1]))
	version := m[2]
	if c.Query("version") != "" {
		return "Explicit core version selected. Application import support unverified.", false
	}
	summary := format == "report" || format == "zip"
	switch app {
	case "v2rayng":
		if version == "2.3.15" && (summary || format == "xray") {
			return "v2rayNG 2.3.15 lists Xray 26.10.31. Full profile import unverified.", false
		}
	case "v2rayn":
		if version == "7.25.6" && (summary || format == "sing-box") {
			return "v2rayN 7.25.6 supports sing-box 1.14. Verify the installed core and profile import.", false
		}
	case "hiddify", "hiddifynext":
		if version == "5.9.15" && (summary || format == "xray") {
			return "Hiddify 5.9.15 lists Xray 26.11.9. Full profile import unverified.", false
		}
	case "nekobox", "nekoboxforandroid":
		if version == "1.4.2" && (summary || format == "sing-box") {
			return "NekoBox for Android 1.4.2 uses sing-box 1.12.19-neko-1. Native export requires 1.14 or newer in 1.x. Try links.", !summary
		}
	case "clashvergerev":
		if version == "2.6.0" && (summary || format == "mihomo") {
			return "Clash Verge Rev 2.6.0 lists Mihomo 1.19.35. Full profile import unverified.", false
		}
	}
	return "Application and format compatibility unverified. Check the installed core version.", false
}
