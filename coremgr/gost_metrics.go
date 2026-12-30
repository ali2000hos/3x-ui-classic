package coremgr

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"golang.org/x/net/netutil"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Prometheus labels are source IPs. Only handler observer events identify authenticated users.
type GostStats struct {
	Identity                                *GostIdentity `json:",omitempty"`
	Name                                    string
	Available                               bool
	Active, Requests, Input, Output, Errors uint64
}

func gostMetricsConfig(i Instance) (map[string]any, error) {
	port := i.Options["metricsPort"]
	if port == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 {
		return nil, errors.New("invalid metrics port")
	}
	return map[string]any{"addr": "127.0.0.1:" + strconv.Itoa(n), "auth": map[string]string{"username": "panel", "password": rand.Text()}}, nil
}

func (m *Manager) GostStats(ctx context.Context) []GostStats {
	m.mu.Lock()
	var list []Instance
	observers := map[string]*gostObserver{}
	for _, i := range m.instances {
		if i.Kind == "gost" && i.Options["metricsPort"] != "" && m.jobs[i.Name] != nil && m.jobs[i.Name].alive() {
			list = append(list, i)
			observers[i.Name] = m.jobs[i.Name].gostObserver
		}
	}
	m.mu.Unlock()
	if len(list) == 0 {
		return nil
	}
	slices.SortFunc(list, func(a, b Instance) int { return strings.Compare(a.Name, b.Name) })
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	out := make([]GostStats, len(list))
	var wg sync.WaitGroup
	for k := range min(4, len(list)) {
		wg.Go(func() {
			for j := k; j < len(list); j += 4 {
				i := list[j]
				out[j] = GostStats{Name: i.Name}
				if ctx.Err() == nil {
					out[j] = readGostMetrics(ctx, filepath.Join(m.root, "data", i.Name, "gost.json"), i)
				}
				out[j].Identity = observers[i.Name].snapshot()
			}
		})
	}
	wg.Wait()
	return out
}

func readGostMetrics(ctx context.Context, file string, i Instance) GostStats {
	empty := GostStats{Name: i.Name}
	var cfg struct {
		Metrics struct{ Auth struct{ Password string } }
	}
	data, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(data, &cfg) != nil || cfg.Metrics.Auth.Password == "" {
		return empty
	}
	port, err := strconv.Atoi(i.Options["metricsPort"])
	if err != nil || port < 1024 || port > 65535 {
		return empty
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(port)+"/metrics", nil)
	if err != nil {
		return empty
	}
	req.SetBasicAuth("panel", cfg.Metrics.Auth.Password)
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return empty
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return empty
	}
	const limit = 2 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit {
		return empty
	}
	return parseGostMetrics(i.Name, string(body))
}

func parseGostMetrics(name, body string) GostStats {
	s := GostStats{Name: name}
	for line := range strings.SplitSeq(body, "\n") {
		metric, rest, ok := strings.Cut(line, "{")
		if !ok {
			continue
		}
		labels, value, ok := strings.Cut(rest, "} ")
		if !ok {
			continue
		}
		if metric == "gost_services" {
			s.Available = value == "1"
			continue
		}
		if !strings.Contains(","+labels+",", `,service="`+name+`",`) {
			continue
		}
		var dst *uint64
		switch metric {
		case "gost_service_requests_in_flight":
			dst = &s.Active
		case "gost_service_requests_total":
			dst = &s.Requests
		case "gost_service_transfer_input_bytes_total":
			dst = &s.Input
		case "gost_service_transfer_output_bytes_total":
			dst = &s.Output
		case "gost_service_handler_errors_total":
			dst = &s.Errors
		default:
			continue
		}
		n, err := strconv.ParseFloat(value, 64)
		if err != nil || n < 0 || math.IsNaN(n) || n >= math.MaxUint64 || math.MaxUint64-*dst < uint64(n) {
			return GostStats{Name: name}
		}
		*dst += uint64(n)
	}
	return s
}

// GOST reports cumulative handler totals on change. They include protocol
// overhead and are never added to Prometheus or subscriber quota totals.
type GostIdentity struct {
	User, Generation                                  string
	CurrentConns, TotalConns, InputBytes, OutputBytes uint64
	At                                                int64
}
type gostObserver struct {
	server      http.Server
	name, token string
	mu          sync.Mutex
	identity    GostIdentity
}

func startGostObserver(i Instance, cfg map[string]any) (*gostObserver, error) {
	if i.Options["mode"] != "socks5" || i.Options["username"] == "" || i.Options["metricsPort"] == "" {
		return nil, nil
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	o := &gostObserver{name: i.Name, token: rand.Text(), identity: GostIdentity{User: i.Options["username"], Generation: rand.Text()}}
	o.server = http.Server{Handler: o, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	cfg["observers"] = []any{map[string]any{"name": "account", "plugin": map[string]any{"type": "http", "addr": "http://" + l.Addr().String() + "/", "token": o.token, "timeout": "2s"}}}
	handler := cfg["services"].([]any)[0].(map[string]any)["handler"].(map[string]any)
	handler["observer"] = "account"
	handler["metadata"] = map[string]any{"observer.period": "1s"}
	go o.server.Serve(netutil.LimitListener(l, 4))
	return o, nil
}
func (o *gostObserver) close() {
	if o != nil {
		o.server.Close()
	}
}
func (o *gostObserver) snapshot() *GostIdentity {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	id := o.identity
	return &id
}

func (o *gostObserver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+o.token)) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var body struct {
		Events []struct {
			Kind, Service, Client, Type string
			Stats                       *struct{ CurrentConns, TotalConns, InputBytes, OutputBytes uint64 }
		}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || json.Unmarshal(raw, &body) != nil || len(body.Events) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ev := body.Events[0]
	s := ev.Stats
	o.mu.Lock()
	id := &o.identity
	if ev.Kind != "handler" || ev.Type != "stats" || ev.Service != o.name || ev.Client != id.User || s == nil || s.TotalConns == 0 || s.CurrentConns > s.TotalConns || s.TotalConns < id.TotalConns || s.InputBytes < id.InputBytes || s.OutputBytes < id.OutputBytes {
		o.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id.TotalConns, id.CurrentConns, id.InputBytes, id.OutputBytes = s.TotalConns, s.CurrentConns, s.InputBytes, s.OutputBytes
	id.At = time.Now().UnixMilli()
	o.mu.Unlock()
	io.WriteString(w, `{"ok":true}`)
}

// No per-flow close in the GOST API. A restart can only target the same
// dedicated, authenticated process whose live count the admin reviewed.
func gostDisconnectAllowed(i Instance, c *child, opts map[string]string) bool {
	if i.Kind != "gost" || i.Options["mode"] != "socks5" || c == nil || !c.alive() {
		return false
	}
	id := c.gostObserver.snapshot()
	return id != nil && id.CurrentConns > 0 && id.User == i.Options["username"] && id.User == opts["disconnectUser"] && id.Generation == opts["generation"]
}

func (o *gostObserver) ready(dir string, i Instance) bool {
	if o == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	return readGostMetrics(ctx, filepath.Join(dir, "gost.json"), i).Available
}
