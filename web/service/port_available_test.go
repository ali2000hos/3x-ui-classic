package service

import (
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
