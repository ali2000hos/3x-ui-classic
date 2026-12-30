package controller

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/session"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/gin-gonic/gin"
)

// An id may hold any character, and only the client it names may change.
func TestClientIDsAreExact(t *testing.T) {
	logger.InitLogger(0)
	gin.SetMode(gin.TestMode)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	ids := []string{"blue", "blue#2", "blue?x=1", "blue%23", "a/b", "a b", "a+b", "../blue"}
	clients := []map[string]any{}
	stats := []xray.ClientTraffic{}
	for i, id := range ids {
		email := fmt.Sprint("e", i)
		clients = append(clients, map[string]any{"password": id, "email": email, "enable": false})
		stats = append(stats, xray.ClientTraffic{Email: email})
	}
	settings, _ := json.Marshal(map[string]any{"clients": clients})
	inbound := &model.Inbound{UserId: 1, Tag: "t", Port: 1, Protocol: model.Trojan, Settings: string(settings), ClientStats: stats}
	if err := database.GetDB().Create(inbound).Error; err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	engine.Use(func(c *gin.Context) { session.SetAPIUser(c, &model.User{Id: 1}) })
	a := &InboundController{}
	engine.POST("/:id/delClient/:clientId", a.delInboundClient)
	engine.POST("/:id/delClient", a.delInboundClient)
	engine.POST("/updateClient/:clientId", a.updateInboundClient)
	engine.POST("/updateClient", a.updateInboundClient)
	post := func(path, kind, body string, want bool) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", kind)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), `"success":true`) != want {
			t.Fatal(path, body, w.Code, w.Body.String())
		}
	}
	// "password comment" of every client, in order
	stored := func() (list []string) {
		t.Helper()
		row, err := a.inboundService.GetInbound(inbound.Id)
		if err != nil {
			t.Fatal(err)
		}
		users, _ := a.inboundService.GetClients(row)
		for _, user := range users {
			list = append(list, user.Password+"|"+user.Comment)
		}
		return
	}
	const form, js = "application/x-www-form-urlencoded", "application/json"
	want := stored()
	for i, id := range ids {
		client := fmt.Sprintf(`{"clients":[{"password":%q,"email":"e%d","comment":"new"}]}`, id, i)
		if i%2 == 0 {
			post("/updateClient", form, url.Values{"id": {fmt.Sprint(inbound.Id)}, "clientId": {id}, "settings": {client}}.Encode(), true)
		} else {
			body, _ := json.Marshal(map[string]any{"id": inbound.Id, "clientId": id, "settings": client})
			post("/updateClient", js, string(body), true)
		}
		want[i] = id + "|new"
		if got := stored(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("update %q: %q", id, got)
		}
	}
	for i := len(ids) - 1; i > 1; i-- {
		body, _ := json.Marshal(map[string]string{"clientId": ids[i]})
		post(fmt.Sprintf("/%d/delClient", inbound.Id), js, string(body), true)
		if got := stored(); fmt.Sprint(got) != fmt.Sprint(want[:i]) {
			t.Fatalf("delete %q: %q", ids[i], got)
		}
	}
	// API users keep the id in the path, where the body does not count
	post("/updateClient/blue", form, url.Values{"id": {fmt.Sprint(inbound.Id)}, "clientId": {"blue#2"}, "settings": {`{"clients":[{"password":"blue","email":"e0","comment":"path"}]}`}}.Encode(), true)
	post(fmt.Sprintf("/%d/delClient/%s", inbound.Id, url.PathEscape("blue#2")), form, "", true)
	if got := stored(); fmt.Sprint(got) != "[blue|path]" {
		t.Fatal(got)
	}
	post(fmt.Sprintf("/%d/delClient", inbound.Id), form, "", false)
	post("/updateClient", form, url.Values{"id": {fmt.Sprint(inbound.Id)}, "settings": {`{"clients":[{}]}`}}.Encode(), false)
}
