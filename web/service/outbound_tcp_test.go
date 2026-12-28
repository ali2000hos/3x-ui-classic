package service

import (
	"net"
	"slices"
	"strconv"
	"testing"
)

func TestOutboundEndpoints(t *testing.T) {
	for outbound, want := range map[string][]string{
		`{"settings":{"address":"a.example","port":443}}`:         {"a.example:443"},
		`{"settings":{"vnext":[{"address":"::1","port":1}]}}`:     {"[::1]:1"},
		`{"settings":{"servers":[{"address":"b","port":2}]}}`:     {"b:2"},
		`{"settings":{"peers":[{"endpoint":"c:3"}]}}`:             nil,
		`{"protocol":"freedom"}`:                                  nil,
		`{"settings":{"address":["10.0.0.2/32"],"secretKey":""}}`: nil,
	} {
		if got := outboundEndpoints(outbound); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", outbound, got, want)
		}
	}
}

func TestOutboundTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	s := &OutboundService{}
	if r := s.TestOutboundTCP(`{"settings":{"address":"127.0.0.1","port":` + port + `}}`); !r.Success {
		t.Fatal(r.Error)
	}
	if r := s.TestOutboundTCP(`{"protocol":"freedom"}`); r.Success || r.Error == "" {
		t.Fatal("nothing to dial passed")
	}
}

func TestParseEgress(t *testing.T) {
	ip, country := parseEgress("fl=1\nip=203.0.113.9\nloc=DE\n")
	if ip != "203.0.113.9" || country != "DE" {
		t.Fatal(ip, country)
	}
	if ip, country = parseEgress("ip=<html>\nloc=XX\n"); ip != "" || country != "" {
		t.Fatal(ip, country)
	}
}
