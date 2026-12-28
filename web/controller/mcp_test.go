package controller

import (
	"context"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/middleware"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPScopes(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	engine := gin.New()
	a := &APIController{}
	a.mountMCP(engine.Group("/custom"))
	read, err := a.settingService.NewNamedAPIToken("audit", service.APITokenRead, 1)
	if err != nil {
		t.Fatal(err)
	}
	full, err := a.settingService.NewNamedAPIToken("ops", service.APITokenFull, 1)
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, method, params string, status int) string {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}`, method, params)
		r := httptest.NewRequest("POST", "http://localhost/custom/panel/api/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	call(read, "tools/list", "{}", 404)
	if err := database.GetDB().Create(&model.Setting{Key: "mcpEnabled", Value: "true"}).Error; err != nil {
		t.Fatal(err)
	}
	call("invalid", "tools/list", "{}", 404)
	// A reverse proxy may forward the configured public domain to a loopback listener.
	proxied := gin.New()
	a.mountMCP(proxied.Group("/custom", middleware.DomainValidatorMiddleware("panel.example")))
	for _, tc := range []struct {
		router *gin.Engine
		want   int
	}{{engine, 403}, {proxied, 200}} {
		r := httptest.NewRequest("POST", "http://panel.example/custom/panel/api/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2053}))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Authorization", "Bearer "+read)
		w := httptest.NewRecorder()
		tc.router.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("loopback Host guard: got %d, want %d", w.Code, tc.want)
		}
	}
	for _, token := range []string{read, full} {
		out := call(token, "tools/list", "{}", 200)
		if !strings.Contains(out, "list_clients") || strings.Contains(out, "set_inbound_enabled") != (token == full) {
			t.Fatal(out)
		}
	}
	for _, name := range []string{"list_clients", "list_inbounds", "server_status"} {
		out := call(read, "tools/call", fmt.Sprintf(`{"name":"%s","arguments":{}}`, name), 200)
		if strings.Contains(out, `"error"`) || strings.Contains(out, `"isError":true`) {
			t.Fatal(out)
		}
	}
	out := call(read, "tools/call", `{"name":"reset_client_traffic","arguments":{}}`, 200)
	if !strings.Contains(out, "error") {
		t.Fatal(out)
	}
	if err := a.settingService.RevokeNamedAPIToken("audit"); err != nil {
		t.Fatal(err)
	}
	call(read, "tools/list", "{}", 404)
}
