package xray

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
	"google.golang.org/grpc"
)

type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

func TestAPIConnectionIsShared(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := &countingListener{Listener: inner}
	server := grpc.NewServer() // no services: every call answers Unimplemented
	go server.Serve(listener)
	defer server.Stop()
	defer resetAPIConn()
	port := inner.Addr().(*net.TCPAddr).Port

	call := func() {
		api := XrayAPI{}
		if err := api.Init(port); err != nil {
			t.Fatal(err)
		}
		defer api.Close()
		if _, _, err := api.GetTraffic(false); err == nil {
			t.Fatal("an empty server answered")
		}
	}
	call()
	call()
	if n := listener.accepted.Load(); n != 1 {
		t.Fatal("connections after two calls:", n)
	}
	resetAPIConn() // a core restart
	call()
	if n := listener.accepted.Load(); n != 2 {
		t.Fatal("connections after a restart:", n)
	}
}
