package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// One connection to the running core, shared by every caller: a connection per call
// cost a TCP and HTTP/2 handshake for every job run and every client change.
var apiConn struct {
	sync.Mutex
	addr string
	conn *grpc.ClientConn
	// the socket the running core's API listens on, for callers that know its port
	port   int
	socket string
}

// apiAddress is where the API known by this port listens.
func apiAddress(port int) string {
	apiConn.Lock()
	defer apiConn.Unlock()
	if apiConn.socket != "" && apiConn.port == port {
		return apiConn.socket
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func isSocketPath(listen string) bool {
	return strings.HasPrefix(listen, "/") || strings.HasPrefix(listen, "@")
}

func sharedAPIConn(addr string) (*grpc.ClientConn, error) {
	apiConn.Lock()
	defer apiConn.Unlock()
	if apiConn.conn != nil && apiConn.addr == addr {
		return apiConn.conn, nil
	}
	target := addr
	options := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(dropWhenUnavailable)}
	if isSocketPath(addr) {
		target = "passthrough:///xray-api"
		options = append(options, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", addr)
		}))
	}
	conn, err := grpc.NewClient(target, options...)
	if err != nil {
		return nil, err
	}
	closeAPIConnLocked()
	apiConn.addr, apiConn.conn = addr, conn
	return conn, nil
}

// dropWhenUnavailable forgets a broken connection, so the next call dials again
// instead of waiting out gRPC's reconnect back-off.
func dropWhenUnavailable(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	err := invoker(ctx, method, req, reply, cc, opts...)
	if status.Code(err) == codes.Unavailable {
		apiConn.Lock()
		if apiConn.conn == cc {
			closeAPIConnLocked()
		}
		apiConn.Unlock()
	}
	return err
}

// resetAPIConn is called when a core starts: the old connection belongs to the old one.
func resetAPIConn(port int, socket string) {
	apiConn.Lock()
	defer apiConn.Unlock()
	closeAPIConnLocked()
	apiConn.port, apiConn.socket = port, socket
}

func closeAPIConnLocked() {
	if apiConn.conn != nil {
		apiConn.conn.Close()
		apiConn.conn = nil
	}
}

// apiInbound returns the inbound the panel reaches the core's API through, and its listen address.
func (c *Config) apiInbound() (*InboundConfig, string) {
	i := slices.IndexFunc(c.InboundConfigs, func(in InboundConfig) bool { return in.Tag == "api" })
	if i < 0 {
		return nil, ""
	}
	var listen string
	_ = json.Unmarshal(c.InboundConfigs[i].Listen, &listen)
	return &c.InboundConfigs[i], listen
}

// apiSocket returns the port and the socket path of the API inbound. The path is empty for TCP.
func (c *Config) apiSocket() (int, string) {
	in, listen := c.apiInbound()
	if in == nil || !isSocketPath(listen) {
		return 0, ""
	}
	path, _, _ := strings.Cut(listen, ",") // the core takes the file mode after a comma
	return in.Port, path
}

// MoveAPIToSocket takes the API off TCP. It has no login, and any proxy user who can make
// the core dial a loopback address would reach it. The port stays in the config, where the
// core ignores it: it names the API inside the panel. An inbound the admin published on
// purpose, or gave its own socket or transport, is left alone.
func (c *Config) MoveAPIToSocket() {
	in, listen := c.apiInbound()
	if in == nil || isSocketPath(listen) || in.Port <= 0 {
		return
	}
	var stream struct{ Network, Security string }
	_ = json.Unmarshal(in.StreamSettings, &stream)
	protocol := strings.ToLower(in.Protocol)
	loopback := strings.EqualFold(listen, "localhost") || net.ParseIP(strings.Trim(listen, "[]")).IsLoopback()
	if !loopback || protocol != "tunnel" && protocol != "dokodemo-door" ||
		!slices.Contains([]string{"", "none"}, stream.Security) || !slices.Contains([]string{"", "tcp", "raw"}, stream.Network) {
		warnAPIOnce("the Xray API inbound is customised and stays on TCP: proxy users may reach it, and it has no login")
		return
	}
	if path := apiSocketPath(); path != "" {
		in.Listen, _ = json.Marshal(path + ",0600")
	}
}

// AddRoutingService lets rules and balancers change without a restart. A template that was
// saved before the panel could do that does not have it. Only beside HandlerService, which
// already gives the caller more, and only with a router: the core does not start without one.
func (c *Config) AddRoutingService() {
	var api map[string]any
	if json.Unmarshal(c.API, &api) != nil || len(c.RouterConfig) == 0 || string(c.RouterConfig) == "null" {
		return
	}
	services, _ := api["services"].([]any)
	at := func(name string) int {
		return slices.IndexFunc(services, func(s any) bool {
			text, _ := s.(string)
			return strings.EqualFold(text, name)
		})
	}
	const name = "RoutingService"
	if i := at(name); i >= 0 { // the core takes any case, twice the same stops it
		if services[i] == name {
			return
		}
		services[i] = name
	} else if at("HandlerService") < 0 {
		return
	} else {
		api["services"] = append(services, name)
	}
	if raw, err := json.Marshal(api); err == nil {
		c.API = raw
	}
}

var apiFolder struct {
	sync.Mutex
	warned        string
	checked, path string
}

func warnAPIOnce(message string) {
	apiFolder.Lock()
	defer apiFolder.Unlock()
	if apiFolder.warned != message {
		apiFolder.warned = message
		logger.Warning(message)
	}
}

// apiSocketPath is a socket in a folder of its own beside config.json, where the panel can
// always write. It is empty where sockets do not work, and the API then stays on TCP: a core
// that cannot open its API does not start at all.
func apiSocketPath() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	dir, err := filepath.Abs(filepath.Join(config.GetBinFolderPath(), "api"))
	if err != nil {
		return ""
	}
	apiFolder.Lock()
	if apiFolder.checked == dir { // decided once: the generated config must not change by itself
		defer apiFolder.Unlock()
		return apiFolder.path
	}
	path := filepath.Join(dir, "xray.sock")
	err = checkSocketFolder(dir, path)
	if err != nil {
		path = ""
	}
	apiFolder.checked, apiFolder.path = dir, path
	apiFolder.Unlock()
	if err != nil {
		warnAPIOnce("the Xray API stays on TCP, where proxy users may reach it: " + err.Error())
	}
	return path
}

func checkSocketFolder(dir, path string) error {
	if len(path) > 100 || strings.Contains(path, ",") {
		return errors.New("the path of the Xray folder is too long or has a comma")
	}
	if err := prepareSocketFolder(dir); err != nil {
		return err
	}
	// some mounted folders refuse sockets
	probe := filepath.Join(dir, "probe")
	_ = os.Remove(probe)
	listener, err := net.Listen("unix", probe)
	if err != nil {
		return err
	}
	return listener.Close()
}

func prepareSocketFolder(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// clearAPISocket removes what a killed core left behind: the next one could not listen.
func clearAPISocket(path string) error {
	if !strings.HasPrefix(path, "/") {
		return nil
	}
	if path == apiSocketPath() {
		if err := prepareSocketFolder(filepath.Dir(path)); err != nil {
			return err
		}
	}
	// the core waits without a limit for this lock, which one that never stopped still holds
	_ = os.Remove(path + ".lock")
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket", path)
	}
	return os.Remove(path)
}
