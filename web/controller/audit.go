package controller

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"
)

// Use route templates only. URLs, request data, response bodies and error text can carry credentials.
func auditWrite(c *gin.Context) {
	if c.Request.Method == "GET" || c.Request.Method == "HEAD" {
		c.Next()
		return
	}
	route, ok := strings.CutPrefix(c.FullPath(), strings.TrimSuffix(c.GetString("base_path"), "/")+"/panel/")
	if !ok {
		c.Next()
		return
	}
	route = strings.TrimPrefix(route, "api/")
	section, action, _ := strings.Cut(route, "/")
	switch route {
	case "xray/", "server/logs/:count", "server/xraylogs/:count", "setting/all", "setting/defaultSettings", "inbounds/onlines", "inbounds/lastOnline", "inbounds/clientIps/:email":
		c.Next()
		return
	}
	user := session.GetLoginUser(c)
	if user == nil {
		c.Next()
		return
	}
	event := model.AdminEvent{Actor: user.Id, Section: section, Action: action, At: time.Now().Unix()}
	if strings.HasPrefix(c.GetHeader("Authorization"), "Bearer ") {
		event.Change = "API token"
	} else {
		event.Change = "panel"
	}
	defer func() {
		if c.GetBool("auditRead") {
			return
		}
		event.Result = "failed"
		if c.Writer.Written() && c.Writer.Status() < 400 && !c.GetBool("auditError") {
			event.Result = "ok"
		}
		if name := c.GetString("auditAction"); name != "" {
			event.Action = name
		}
		if diff := c.GetString("auditDiff"); diff != "" {
			event.Change += " / " + diff
		}
		saveAudit(event)
	}()
	c.Next()
}

func saveAudit(event model.AdminEvent) {
	db := database.GetDB()
	if db == nil {
		return
	}
	if db.Create(&event).Error != nil {
		logger.Warning("Admin audit event unavailable")
		return
	}
	if db.Where("id <= ? OR at < ?", event.ID-2000, event.At-30*86400).Delete(&model.AdminEvent{}).Error != nil {
		logger.Warning("Admin audit retention failed")
	}
}

func auditInboundMutation(c *gin.Context, id int) func() {
	svc := service.InboundService{}
	old, err := svc.GetInbound(id)
	if err != nil || old.UserId != session.GetLoginUser(c).Id {
		return func() {}
	}
	return func() {
		if next, e := svc.GetInbound(id); e == nil && next.UserId == old.UserId {
			auditInbound(c, old, next)
		}
	}
}

func auditInbound(c *gin.Context, old, next *model.Inbound) {
	svc := service.InboundService{}
	a, _ := svc.GetClients(old)
	b, _ := svc.GetClients(next)
	enabled := func(users []model.Client) int {
		n := 0
		for _, u := range users {
			if u.Enable {
				n++
			}
		}
		return n
	}

	graph := "" // only sing-box keeps a core config in its settings; decoding a large client list is slow
	if old.Protocol == model.SingBox || next.Protocol == model.SingBox {
		graph = auditGraph(old.Settings, next.Settings, "config.")
	}
	c.Set("auditDiff", fmt.Sprintf("inbound %d enabled %t -> %t, port %d -> %d, settings changed %t, transport changed %t, quota %d -> %d, expiry %d -> %d, clients %d -> %d, enabled clients %d -> %d", old.Id, old.Enable, next.Enable, old.Port, next.Port, old.Settings != next.Settings, old.StreamSettings != next.StreamSettings, old.Total, next.Total, old.ExpiryTime, next.ExpiryTime, len(a), len(b), enabled(a), enabled(b))+graph+auditChanges(old.StreamSettings, next.StreamSettings, "network", "security", "tlsSettings.certificates", "realitySettings", "wsSettings", "grpcSettings", "xhttpSettings"))

}

func auditRows(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var rows []model.AdminEvent
	err := database.GetDB().Where("actor=? AND at>=?", session.GetLoginUser(c).Id, time.Now().Unix()-30*86400).Order("id DESC").Limit(200).Find(&rows).Error
	jsonObj(c, rows, err)
}

// Paths are constants supplied by the controller. No input keys, values, hashes
// or free-form parse errors are copied into an event, even for malformed JSON.
func auditChanges(before, after string, paths ...string) string {
	if before == after {
		return ""
	}
	decode := func(raw string) (any, bool) {
		if strings.TrimSpace(raw) == "" {
			return nil, true
		}
		var v any
		d := json.NewDecoder(strings.NewReader(raw))
		d.UseNumber()
		if !json.Valid([]byte(raw)) || d.Decode(&v) != nil {
			return nil, false
		}
		return v, true
	}
	a, ok := decode(before)
	b, valid := decode(after)
	if !ok || !valid {
		return ", unstructured change"
	}
	var changes strings.Builder
	for _, path := range paths {
		lookup := func(root any) []any {
			var values []any
			var walk func(any, []string)
			walk = func(v any, keys []string) {
				if list, ok := v.([]any); ok {
					for _, item := range list {
						if len(keys) == 0 {
							values = append(values, item)
						} else {
							walk(item, keys)
						}
					}
				} else if len(keys) == 0 {
					if v != nil {
						values = append(values, v)
					}
				} else if obj, ok := v.(map[string]any); ok {
					walk(obj[keys[0]], keys[1:])
				}
			}
			walk(root, strings.Split(path, "."))
			return values
		}
		old, next := lookup(a), lookup(b)
		if reflect.DeepEqual(old, next) {
			continue
		}
		fmt.Fprintf(&changes, ", %s %d -> %d", path, len(old), len(next))
		if len(old) == len(next) {
			changed := 0
			for i := range old {
				if !reflect.DeepEqual(old[i], next[i]) {
					changed++
				}
			}
			fmt.Fprintf(&changes, " (%d modified)", changed)
		}
	}
	return changes.String()
}

func auditGraph(a, b, prefix string) string {
	paths := []string{"inbounds", "outbounds", "dns.servers", "dns.rules", "route.rules", "route.rule_set", "route.final", "routing.rules", "routing.balancers", "endpoints", "services", "http_clients", "certificate_providers"}
	for i := range paths {
		paths[i] = prefix + paths[i]
	}
	return auditChanges(a, b, paths...)
}
