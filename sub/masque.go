package sub

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

func masqueHeaders(c model.Client) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Email+":"+c.Password))}
}

func masqueALPN(offered string) string {
	protocols := strings.FieldsFunc(offered, func(r rune) bool { return r == ',' || r == ' ' })
	if slices.Contains(protocols, "h2") && !slices.Contains(protocols, "h3") {
		return "h2"
	}
	return "h3"
}

// In the v2rayNG link format only WARP puts a key in userinfo.
// Basic authentication is carried by the headers query parameter.
func (s *SubService) genMasqueLink(in *model.Inbound, email string) string {
	clients, _ := s.inboundService.GetClients(in)
	i := findClientIndex(clients, email)
	if i < 0 || clients[i].Password == "" {
		return ""
	}
	stream := unmarshalStreamSettings(in.StreamSettings)
	if stream["security"] != "tls" {
		return ""
	}
	params := map[string]string{"type": "masque"}
	applyShareTLSParams(stream, params)
	opts, _ := stream["masqueSettings"].(map[string]any)
	if path, _ := opts["path"].(string); path != "" {
		params["path"] = path
	}
	headers, _ := json.Marshal(masqueHeaders(clients[i]))
	params["headers"] = string(headers)
	endpoints, _ := stream["externalProxy"].([]any)
	if len(endpoints) == 0 {
		endpoints = []any{map[string]any{"dest": s.resolveInboundAddress(in), "port": float64(in.Port)}}
	}
	var links []string
	for _, entry := range endpoints {
		ep, _ := entry.(map[string]any)
		host, _ := ep["dest"].(string)
		port, _ := ep["port"].(float64)
		if host == "" || port == 0 || ep["forceTls"] == "none" {
			continue
		}
		p := maps.Clone(params)
		if sni, fp, alpn := endpointTLS(ep); sni != "" || fp != "" || len(alpn) > 0 {
			if sni != "" {
				p["sni"] = sni
			}
			if fp != "" {
				p["fp"] = fp
			}
			if len(alpn) > 0 {
				p["alpn"] = strings.Join(alpn, ",")
			}
		}
		p["alpn"] = masqueALPN(p["alpn"])
		extra, _ := ep["remark"].(string)
		link := buildLinkWithParams("masque://"+hostPort(host, int(port)), p, s.genRemark(in, email, extra))
		links = append(links, strings.ReplaceAll(link, "+", "%20"))
	}
	return strings.Join(links, "\n")
}

func masqueOutbound(in *model.Inbound, stream map[string]any, c model.Client) json_util.RawMessage {
	opts, _ := stream["masqueSettings"].(map[string]any)
	out := map[string]any{"headers": masqueHeaders(c)}
	if path, _ := opts["path"].(string); path != "" {
		out["path"] = path
	}
	stream["masqueSettings"] = out
	tls, _ := stream["tlsSettings"].(map[string]any)
	alpn, _ := tls["alpn"].([]any)
	var names []string
	for _, v := range alpn {
		if name, ok := v.(string); ok {
			names = append(names, name)
		}
	}
	if typed, ok := tls["alpn"].([]string); ok {
		names = typed
	}
	if tls != nil {
		tls["alpn"] = []string{masqueALPN(strings.Join(names, ","))}
	}
	raw, _ := json.Marshal(map[string]any{"protocol": "masque", "tag": "proxy", "settings": map[string]any{"address": in.Listen, "port": in.Port}, "streamSettings": stream})
	return raw
}
