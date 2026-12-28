package sub

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestProfileURL(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/sub/abc", nil)
	for _, tc := range []struct {
		set  string
		hide bool
		want string
	}{
		{"", false, "https://h:1/sub/abc"}, // unchanged for existing installs
		{"", true, ""},
		{"https://example.com", false, "https://example.com"},
		{"https://example.com", true, "https://example.com"},
	} {
		a := &SUBController{subProfileUrl: tc.set, options: SubOptions{HideProfileUrl: tc.hide}}
		if got := a.profileURL(c, "https", "h:1"); got != tc.want {
			t.Errorf("set=%q hide=%v: got %q, want %q", tc.set, tc.hide, got, tc.want)
		}
	}
}
