package service

import (
	"encoding/json"
	"net"
	"strconv"
	"time"
)

type outboundServer struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// outboundEndpoints lists the servers an outbound connects to, in any of the shapes
// the core accepts.
func outboundEndpoints(outboundJSON string) []string {
	var outbound struct {
		Settings struct {
			outboundServer
			Vnext   []outboundServer `json:"vnext"`
			Servers []outboundServer `json:"servers"`
		} `json:"settings"`
	}
	if json.Unmarshal([]byte(outboundJSON), &outbound) != nil {
		return nil
	}
	var endpoints []string
	s := outbound.Settings
	for _, server := range append(append([]outboundServer{s.outboundServer}, s.Vnext...), s.Servers...) {
		if server.Address != "" && server.Port > 0 && server.Port < 65536 {
			endpoints = append(endpoints, net.JoinHostPort(server.Address, strconv.Itoa(server.Port)))
		}
	}
	return endpoints
}

// TestOutboundTCP measures a plain TCP connection to the outbound's first reachable
// server. It says nothing about the proxy protocol behind the port.
func (s *OutboundService) TestOutboundTCP(outboundJSON string) *TestOutboundResult {
	result := &TestOutboundResult{Error: "Outbound has no server address"}
	for _, endpoint := range outboundEndpoints(outboundJSON) {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", endpoint, 5*time.Second)
		if err != nil {
			result.Error = err.Error()
			continue
		}
		delay := time.Since(start).Milliseconds()
		conn.Close()
		return &TestOutboundResult{Success: true, Delay: delay}
	}
	return result
}
