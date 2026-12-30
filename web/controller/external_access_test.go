package controller

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/session"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestExternalLinkOwner(t *testing.T) {
	if e := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	in := model.Inbound{UserId: 1, Tag: "demo", Port: 11002}
	for _, row := range []any{&in, &xray.ClientTraffic{InboundId: 1, Email: "a"}, &model.ClientExternalLink{Email: "a", Kind: "link", Value: "trojan://demo@h:1"}} {
		if e := db.Create(row).Error; e != nil {
			t.Fatal(e)
		}
	}
	engine := gin.New()
	user := model.User{Id: 2}
	engine.Use(func(c *gin.Context) { session.SetAPIUser(c, &user) })
	initClientExtrasRoutes(engine.Group("/"))
	for _, method := range []string{"GET", "POST"} {
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, httptest.NewRequest(method, "/externalLinks/a", nil))
		if w.Code != 404 || w.Body.Len() != 0 {
			t.Fatal(method, w.Code)
		}
	}
	user.Id = 1
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest("GET", "/externalLinks/a", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "trojan://demo") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code)
	}
}
