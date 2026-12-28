package service

import (
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"net"
	"testing"
)

func TestNewSocketOnOccupiedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	in := &model.Inbound{Enable: true, Protocol: "vless", Listen: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	if checkNewSocket(in, nil) == nil {
		t.Fatal("busy port not detected")
	}
	if err := checkNewSocket(in, []*model.Inbound{in}); err != nil {
		t.Fatal("the core's own listener was refused", err)
	}
}

func TestMTProtoRoutingSocket(t *testing.T) {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	in := &model.Inbound{Enable: true, Protocol: model.MTProto, Port: port, Listen: "127.0.0.1", Settings: fmt.Sprintf(`{"routeThroughXray":true,"routeXrayPort":%d}`, port)}
	if checkNewSocket(in, []*model.Inbound{in}) == nil {
		t.Fatal("public and internal ports cannot coincide")
	}
	in.Port = port - 1
	owner := *in
	owner.Settings = "{}"
	if checkNewSocket(in, []*model.Inbound{&owner}) == nil {
		t.Fatal("occupied bridge port ignored")
	}
	if err := checkNewSocket(in, []*model.Inbound{in}); err != nil {
		t.Fatal(err)
	}
}
