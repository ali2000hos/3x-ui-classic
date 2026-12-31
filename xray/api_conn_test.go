package xray

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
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
	defer resetAPIConn(0, "")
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
	resetAPIConn(0, "") // a core restart
	call()
	if n := listener.accepted.Load(); n != 2 {
		t.Fatal("connections after a restart:", n)
	}
}

func TestAPIMovesToSocket(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	dir, err := os.MkdirTemp("", "api") // t.TempDir is too long for a socket path on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	t.Setenv("XUI_BIN_FOLDER", dir)
	socket := filepath.Join(dir, "api", "xray.sock")
	listen := func(inbound string) string {
		c := &Config{}
		if err := json.Unmarshal([]byte(`{"inbounds":[`+inbound+`]}`), c); err != nil {
			t.Fatal(err)
		}
		c.MoveAPIToSocket()
		return string(c.InboundConfigs[0].Listen)
	}
	for _, inbound := range []string{
		`{"tag":"api","listen":"127.0.0.1","port":62789,"protocol":"tunnel"}`,
		`{"tag":"api","listen":"127.0.0.1","port":1000,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}`,
	} {
		if got := listen(inbound); got != `"`+socket+`,0600"` {
			t.Error(inbound, got)
		}
	}
	// what an admin set up for an own tool stays
	for inbound, want := range map[string]string{
		`{"tag":"api","listen":"0.0.0.0","port":62789,"protocol":"tunnel"}`:                                       `"0.0.0.0"`,
		`{"tag":"api","port":62789,"protocol":"tunnel"}`:                                                          ``,
		`{"tag":"api","listen":"127.0.0.1","port":62789,"protocol":"tunnel","streamSettings":{"security":"tls"}}`: `"127.0.0.1"`,
		`{"tag":"api","listen":"127.0.0.1","port":62789,"protocol":"vless"}`:                                      `"127.0.0.1"`,
		`{"tag":"api","listen":"/run/own.sock","port":62789,"protocol":"tunnel"}`:                                 `"/run/own.sock"`,
		`{"tag":"mine","listen":"127.0.0.1","port":62789,"protocol":"tunnel"}`:                                    `"127.0.0.1"`,
	} {
		if got := listen(inbound); got != want {
			t.Error(inbound, got)
		}
	}

	if info, err := os.Stat(filepath.Dir(socket)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal(info, err)
	}
	left, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	left.SetUnlinkOnClose(false)
	left.Close()
	if err := clearAPISocket(socket); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatal("the stale socket stayed:", err)
	}
	if err := os.WriteFile(socket, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if clearAPISocket(socket) == nil {
		t.Fatal("removed a file that is not a socket")
	}
}

// A template from before live changes gets the service they need, once.
func TestAddRoutingService(t *testing.T) {
	for services, want := range map[string]string{
		`["HandlerService","StatsService"]`:                  `["HandlerService","StatsService","RoutingService"]`,
		`["HandlerService","routingservice"]`:                `["HandlerService","RoutingService"]`,
		`["LoggerService","RoutingService"]`:                 `["LoggerService","RoutingService"]`,
		`["StatsService"]`:                                   `["StatsService"]`,
		`["handlerservice"]`:                                 `["handlerservice","RoutingService"]`,
		`["HandlerService","RoutingService","StatsService"]`: `["HandlerService","RoutingService","StatsService"]`,
	} {
		c := &Config{API: []byte(`{"tag":"api","services":` + services + `}`), RouterConfig: []byte(`{"rules":[]}`)}
		c.AddRoutingService()
		c.AddRoutingService()
		var api struct {
			Tag      string
			Services json.RawMessage
		}
		if err := json.Unmarshal(c.API, &api); err != nil || api.Tag != "api" || string(api.Services) != want {
			t.Error(services, string(c.API), err)
		}
	}
	for _, routing := range []string{"", "null"} { // the core does not start with the service and no router
		c := &Config{API: []byte(`{"services":["HandlerService"]}`), RouterConfig: []byte(routing)}
		if c.AddRoutingService(); string(c.API) != `{"services":["HandlerService"]}` {
			t.Error(routing, string(c.API))
		}
	}
	(&Config{}).AddRoutingService()
}
