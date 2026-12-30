package sub

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Filter before building configs, including settings read directly by peer generators.
func (s *SubService) exportInbounds(id string, p *subProfile) ([]*model.Inbound, error) {
	if id == "" {
		return nil, nil
	}
	ins, err := s.getInboundsBySubId(id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	var result []*model.Inbound
	for _, in := range ins {
		if p != nil && !p.matches(in.Remark) || in.Total > 0 && in.Up+in.Down >= in.Total || in.ExpiryTime > 0 && in.ExpiryTime <= now {
			continue
		}
		var settings map[string]json.RawMessage
		var clients []json.RawMessage
		if json.Unmarshal([]byte(in.Settings), &settings) != nil || json.Unmarshal(settings["clients"], &clients) != nil {
			continue
		}
		var stats []xray.ClientTraffic
		active := clients[:0]
		for _, raw := range clients {
			var u model.Client
			// GetClients keeps a client with a field of another type, such as "tgId": "" from the old form.
			var mistyped *json.UnmarshalTypeError
			if err := json.Unmarshal(raw, &u); err != nil && !errors.As(err, &mistyped) || u.SubID != id || u.Reverse != nil {
				continue
			}
			row := s.getClientTraffics(in.ClientStats, u.Email)
			if !stillInService(u, row) || row.Total > 0 && row.Up+row.Down >= row.Total || row.ExpiryTime > 0 && row.ExpiryTime <= now {
				continue
			}
			active = append(active, raw)
			if row.Email != "" {
				stats = append(stats, row)
			}
		}
		if len(active) == 0 {
			continue
		}
		if len(active) != len(clients) {
			settings["clients"], err = json.Marshal(active)
			if err != nil {
				return nil, err
			}
			data, err := json.Marshal(settings)
			if err != nil {
				return nil, err
			}
			in.Settings = string(data)
		}
		in.ClientStats = stats
		s.throughFallback(in)
		result = append(result, in)
	}
	return result, nil
}

func compatibleClient(format, version string) bool {
	if version == "" {
		return true
	}
	version = strings.TrimPrefix(version, "v")
	var major, minor, patch int
	if _, e := fmt.Sscanf(version, "%d.%d.%d", &major, &minor, &patch); e != nil || version != fmt.Sprintf("%d.%d.%d", major, minor, patch) || patch < 0 || minor < 0 {
		return false
	}
	switch format {
	case "sing-box":
		return major == 1 && minor >= 14
	case "mihomo":
		return major == 1 && minor >= 19
	case "xray":
		return major >= 26
	}
	return false
}

func (a *SUBController) export(c *gin.Context, format string) {
	switch format {
	case "xray", "sing-box":
		if !a.jsonEnabled {
			c.Status(404)
			return
		}
	case "mihomo":
		if !a.clashEnabled {
			c.Status(404)
			return
		}
	case "zip", "links", "wireguard", "report", "doh-health":
	default:
		c.Status(400)
		return
	}
	version := c.Query("version")
	if version == "" && (format == "sing-box" || format == "mihomo" || format == "xray") {
		if v, ok := strings.CutPrefix(strings.ToLower(c.Request.UserAgent()), format+"/"); ok {
			version, _, _ = strings.Cut(v, " ")
		}
	}
	advice, incompatible := clientAdvice(c, format)
	if advice != "" {
		c.Header("X-Client-Compatibility", advice)
	}
	if incompatible || !compatibleClient(format, version) {
		c.String(422, "Unsupported client version")
		return
	}
	if !a.admitDevice(c, deviceExport) {
		return
	}
	id := c.Param("subid")
	name := c.Query("profile")
	p := a.selectedProfile(name)
	if name != "" && p == nil {
		c.Status(404)
		return
	}
	ins, err := a.subService.exportInbounds(id, p)
	if err != nil || len(ins) == 0 {
		c.Status(404)
		return
	}
	scheme, host, authority, _ := a.subService.ResolveRequest(c)
	var stats []xray.ClientTraffic
	for _, in := range ins {
		stats = append(stats, in.ClientStats...)
	}
	if !a.prepareDoH(c, p, format) {
		return
	}
	files, skipped, report := a.buildExport(format, id, host, c.Request.UserAgent(), p, ins)
	if advice != "" {
		report = advice + "\n" + report
	}
	if format == "report" {
		c.Data(200, "text/plain; charset=utf-8", []byte(report))
		return
	}
	bundle := format == "zip"
	if (bundle || format == "wireguard") && report != "" && len(files) > 0 {
		files["compatibility.txt"] = []byte(report)
	}
	if len(files) == 0 {
		if report != "" {
			c.Data(422, "text/plain; charset=utf-8", []byte(report))
			return
		}
		c.String(422, "No compatible active configuration for this profile and format")
		return
	}
	if len(skipped) > 0 {
		c.Header("X-Skipped-Configs", strings.Join(skipped, ","))
	}
	var data []byte
	mime := "application/json"
	if bundle || format == "wireguard" {
		data, err = zipConfigs(files)
		if err != nil {
			c.Status(422)
			return
		}
		mime = "application/zip"
		c.Header("Content-Disposition", `attachment; filename="client-configs.zip"`)
	} else {
		for _, b := range files {
			data = b
		}
		if format == "links" {
			mime = "text/plain; charset=utf-8"
		}
		if format == "mihomo" {
			mime = "application/yaml"
		}
	}
	a.ApplyCommonHeaders(c, trafficHeader(stats), a.updateInterval, a.subTitle, a.subSupportUrl, a.profileURL(c, scheme, authority), a.subAnnounce, a.subEnableRouting, a.subRoutingRules)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(200, mime, data)
}

func zipConfigs(files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	size := 0
	for name, data := range files {
		size += len(data)
		if len(files) > 512 || size > 16<<20 || len(data) == 0 || len(name) > 128 || name == "." || name == ".." || name == "" || strings.ContainsAny(name, "/\\:\x00\r\n") {
			return nil, errors.New("invalid or oversized client archive")
		}
		entry, e := writer.Create(name)
		if e != nil {
			return nil, e
		}
		if _, e = entry.Write(data); e != nil {
			return nil, e
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (a *SUBController) buildExport(format, id, host, ua string, p *subProfile, ins []*model.Inbound) (map[string][]byte, []string, string) {
	var notes strings.Builder
	current := "links"
	if p == nil {
		p = &subProfile{}
	}
	p.report = func(protocol string, index int, reason string) { reportItem(&notes, current, protocol, index, reason) }
	files := map[string][]byte{}
	var skipped []string
	add := func(name, body string, err error) {
		valid := err == nil && strings.TrimSpace(body) != ""
		switch path.Ext(name) {
		case ".json":
			valid = valid && json.Valid([]byte(body)) && body != "[]" && body != "null"
		case ".yaml":
			var obj struct {
				Proxies []any `yaml:"proxies"`
			}
			valid = valid && yaml.Unmarshal([]byte(body), &obj) == nil && len(obj.Proxies) > 0
		}
		if valid {
			files[name] = []byte(body)
		} else {
			skipped = append(skipped, name)
			reason := exportReason(err)
			fmt.Fprintf(&notes, "%s: %s\n", name, reason)
		}
	}
	bundle := format == "zip" || format == "report"
	rawAllowed := p.Warp == "" && p.Chain == "" && p.Fragment == nil && p.ECH == "" && !p.PrivateDoH
	if (bundle || format == "links") && rawAllowed {
		local := *a.subService
		local.linkReport = p
		local.sip022 = a.options.SIP022 && !strings.Contains(strings.ToLower(ua), "shadowrocket")
		links, _, _, e := local.linksFor(id, host, ins)
		add("links.txt", strings.Join(links, "\n"), e)
	}
	if bundle && !rawAllowed {
		skipped = append(skipped, "links.txt")
		notes.WriteString("links.txt: cannot enforce requested transport, ECH or private DNS\n")
	}
	if a.jsonEnabled && (bundle || format == "xray") {
		current = "xray"
		body, _, e := a.subJsonService.GetProfileJSON(id, host, p)
		add("xray.json", body, e)
	}
	if a.jsonEnabled && (bundle || format == "sing-box") {
		current = "sing-box"
		body, _, e := a.subClashService.GetSingBox(id, host, p)
		add("sing-box.json", body, e)
	}
	if a.clashEnabled && (bundle || format == "mihomo") {
		current = "mihomo"
		body, _, e := a.subClashService.GetMihomo(id, host, p)
		add("mihomo.yaml", body, e)
	}
	if (bundle || format == "wireguard") && !p.PrivateDoH {
		current = "wireguard"
		configs, e := a.subService.wireFiles(id, host, p)
		if e == nil {
			for name, data := range configs {
				files[name] = data
			}
		} else {
			skipped = append(skipped, "wireguard")
			fmt.Fprintf(&notes, "wireguard: %s\n", exportReason(e))
		}
	}

	if len(skipped) > 0 {
		fmt.Fprintf(&notes, "Unsupported or unavailable for this profile: %s\n", strings.Join(skipped, ", "))
	}
	if format == "report" {
		if !a.jsonEnabled {
			notes.WriteString("Xray and sing-box disabled\n")
		}
		if !a.clashEnabled {
			notes.WriteString("Mihomo disabled\n")
		}
		fmt.Fprintf(&notes, "%d active inbound(s), %d generated file(s)\n", len(ins), len(files))
	}
	return files, skipped, notes.String()
}
