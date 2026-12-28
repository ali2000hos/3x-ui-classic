package sub

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

func TestRemoteRouting(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	body, status := `{ "Name": "x" }`, http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer server.Close()

	r := newRemoteRouting(server.URL)
	r.client = server.Client() // the real one refuses loopback
	want := "happ://routing/onadd/" + base64.StdEncoding.EncodeToString([]byte(`{"Name":"x"}`))
	if got := r.get(); got != "" {
		t.Fatal("waited for the network:", got)
	}
	r.wg.Wait()
	if got := r.get(); got != want {
		t.Fatalf("got %q", got)
	}

	// an old value is served while a failing refresh runs, and kept after it
	status, r.fetched, r.tried = http.StatusInternalServerError, time.Time{}, time.Time{}
	if got := r.get(); got != want {
		t.Fatal(got)
	}
	r.wg.Wait()
	if got := r.get(); got != want {
		t.Fatal("lost the last good value:", got)
	}
}

func TestNormalizeHappRouting(t *testing.T) {
	ok := "happ://routing/add/" + base64.StdEncoding.EncodeToString([]byte(`{}`))
	for _, good := range []string{ok, "happ://routing/off", `{"a":1}`} {
		if _, err := normalizeHappRouting(good); err != nil {
			t.Error(good, err)
		}
	}
	for _, bad := range []string{"", "<html>", "[1]", "null", "happ://routing/add/!!!", "happ://add/x", ok + "\nX: y"} {
		if got, err := normalizeHappRouting(bad); err == nil {
			t.Error("accepted", bad, got)
		}
	}
	for value, remote := range map[string]bool{"https://a.example/r.json": true, ok: false, "http://a.example": false, "https://u@a.example": false} {
		if _, got := remoteRoutingURL(value); got != remote {
			t.Error(value, got)
		}
	}
}

func TestRoutingURLIsNeverSent(t *testing.T) {
	const source = "https://rules.invalid/r.json?token=secret"
	a := &SUBController{remoteRouting: newRemoteRouting(source)}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/sub/x", nil)
	a.ApplyCommonHeaders(c, "", "12", "", "", "", "", false, source)
	if got := w.Header().Get("Routing"); got != "" {
		t.Fatal("sent", got)
	}
}

func TestRemoteJSONProfile(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	body := `[{"domain":["example.org"],"outboundTag":"block"}]`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }))
	defer srv.Close()
	r := newRemoteRouting(srv.URL)
	r.jsonRules = true
	r.client = srv.Client()
	r.get()
	r.wg.Wait()
	if r.get() != body {
		t.Fatal("failed to publish rules")
	}
	prev := body
	body = `[{"domain":["example.org"],"outboundTag":"unknown"}]`
	r.tried, r.fetched = time.Time{}, time.Time{}
	r.get()
	r.wg.Wait()
	if r.get() != prev {
		t.Fatal("lost the last working remote rules")
	}
}
