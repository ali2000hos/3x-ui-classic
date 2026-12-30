package service

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// transportBits says which kind of socket an inbound opens on its port: a TCP and a
// UDP inbound can share one port number.
type transportBits uint8

const (
	transportTCP transportBits = 1 << iota
	transportUDP
)

func inboundTransports(inbound *model.Inbound) transportBits {
	if inbound.Protocol == model.SingBox {
		return transportTCP | transportUDP
	}
	if inbound.Protocol == model.Mieru {
		var cfg struct{ Protocol string }
		if json.Unmarshal([]byte(inbound.Settings), &cfg) == nil && cfg.Protocol == "UDP" {
			return transportUDP
		}
		return transportTCP
	}
	if inbound.Protocol == model.TrustTunnel {
		var cfg struct{ Protocol string }
		_ = json.Unmarshal([]byte(inbound.Settings), &cfg)
		if cfg.Protocol == "http2" {
			return transportTCP
		}
		return transportTCP | transportUDP
	}
	var stream struct {
		Network     string `json:"network"`
		Security    string `json:"security"`
		TLSSettings struct {
			ALPN []string `json:"alpn"`
		} `json:"tlsSettings"`
	}
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	var settings struct {
		Network        string `json:"network"`
		AllowedNetwork string `json:"allowedNetwork"`
		UDP            bool   `json:"udp"`
	}
	_ = json.Unmarshal([]byte(inbound.Settings), &settings)

	// the transport the stream settings put the inbound on
	carrier := transportTCP
	switch {
	case stream.Network == "kcp", stream.Network == "quic":
		carrier = transportUDP
	case stream.Network == "xhttp" && stream.Security == "tls" && slices.Equal(stream.TLSSettings.ALPN, []string{"h3"}):
		carrier = transportUDP
	}

	switch string(inbound.Protocol) {
	case "hysteria", "hysteria2", "wireguard", "amneziawg", "tuic":
		return transportUDP
	case "shadowsocks", "tunnel", "dokodemo-door":
		list := settings.Network
		if settings.AllowedNetwork != "" {
			list = settings.AllowedNetwork
		}
		if list == "" {
			list = "tcp"
		}
		var bits transportBits
		for part := range strings.SplitSeq(list, ",") {
			switch strings.TrimSpace(part) {
			case "tcp":
				bits |= carrier
			case "udp":
				bits |= transportUDP
			}
		}
		if bits != 0 {
			return bits
		}
		return transportTCP | transportUDP
	case "socks", "mixed":
		if settings.UDP {
			return carrier | transportUDP
		}
	}
	return carrier
}

// freeTag returns the tag, suffixed if another inbound already has it.
func (s *InboundService) freeTag(tag string, ignoreId int) (string, error) {
	candidate := tag
	for n := 2; ; n++ {
		var count int64
		err := database.GetDB().Model(model.Inbound{}).Where("tag = ? AND id != ?", candidate, ignoreId).Count(&count).Error
		if err != nil || count == 0 {
			return candidate, err
		}
		candidate = fmt.Sprintf("%s-%d", tag, n)
	}
}
