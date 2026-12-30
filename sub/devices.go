package sub

import (
	"encoding/base64"
	"net/http"
	"strings"

	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

type deviceFormat int

const (
	deviceLinks deviceFormat = iota
	deviceJSON
	deviceClash
	deviceExport
)

// admitDevice applies the device limit of a subscription. A refused device is answered
// here with a single dead server named after the reason, which replaces in its app the
// servers it may have fetched before.
func (a *SUBController) admitDevice(c *gin.Context, format deviceFormat) bool {
	verdict, err := (&service.ClientExtrasService{}).CheckDevice(c.Param("subid"), service.DeviceRequest{
		ID:        c.GetHeader("X-HWID"),
		UserAgent: c.GetHeader("User-Agent"),
		Device: strings.TrimSpace(strings.Join([]string{
			c.GetHeader("X-Device-OS"), c.GetHeader("X-Ver-OS"), c.GetHeader("X-Device-Model"),
		}, " ")),
	})
	if err != nil {
		logger.Warning("sub: unable to check the device limit:", err)
		c.String(http.StatusInternalServerError, "Error!")
		return false
	}
	reason := ""
	switch verdict {
	case service.DeviceUnlimited:
		return true
	case service.DeviceAllowed:
		c.Header("X-Hwid-Active", "true")
		c.Header("X-Hwid-Allowed", "true")
		return true
	case service.DeviceNoID:
		c.Header("X-Hwid-Not-Supported", "true")
		reason = "This app sends no device ID"
	case service.DeviceOverLimit:
		c.Header("X-Hwid-Max-Devices-Reached", "true")
		reason = "Device limit reached"
	case service.DeviceBlocked:
		reason = "Device blocked"
	}
	c.Header("X-Hwid-Active", "true")
	c.Header("Profile-Update-Interval", a.updateInterval)

	switch format {
	case deviceExport:
		c.Status(http.StatusForbidden)
	case deviceJSON:
		c.Data(http.StatusOK, "text/plain; charset=utf-8", a.subJsonService.infoConfig(reason))
	case deviceClash:
		profile, err := yaml.Marshal(map[string]any{
			"proxies":      []any{map[string]any{"name": reason, "type": "socks5", "server": "127.0.0.1", "port": 1080}},
			"proxy-groups": []any{map[string]any{"name": "PROXY", "type": "select", "proxies": []string{reason}}},
			"rules":        []any{"MATCH,PROXY"},
		})
		if err != nil {
			c.String(http.StatusInternalServerError, "Error!")
			return false
		}
		c.Data(http.StatusOK, "application/yaml; charset=utf-8", profile)
	default:
		body := infoLink(reason) + "\n"
		if a.subEncrypt {
			body = base64.StdEncoding.EncodeToString([]byte(body))
		}
		c.String(http.StatusOK, body)
	}
	return false
}
