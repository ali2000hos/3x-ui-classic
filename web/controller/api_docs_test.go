package controller

import (
	"context"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/web/global"

	"github.com/gin-gonic/gin"
	"github.com/robfig/cron/v3"
)

type idleServer struct{ cron *cron.Cron }

func (s idleServer) GetCron() *cron.Cron     { return s.cron }
func (s idleServer) GetCtx() context.Context { return context.Background() }
func (s idleServer) GetWSHub() any           { return nil }

func TestEveryRouteIsDocumented(t *testing.T) {
	global.SetWebServer(idleServer{cron.New()}) // never started
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	g := engine.Group("/base/")
	NewIndexController(g)
	NewXUIController(g)
	NewAPIController(g, nil)

	seen := map[string]bool{}
	for _, route := range engine.Routes() {
		key := route.Method + " /" + strings.TrimPrefix(route.Path, "/base/")
		seen[key] = true
		if apiDocs[key] == "" {
			t.Error("not documented:", key)
		}
	}
	for key := range apiDocs {
		if !seen[key] {
			t.Error("documented but not served:", key)
		}
	}
	list := apiDocRoutes(engine.Routes(), "/base/")
	if len(list) != len(apiDocs) || !strings.HasPrefix(list[0].Path, "/base/") {
		t.Fatal(len(list), len(apiDocs))
	}
}
