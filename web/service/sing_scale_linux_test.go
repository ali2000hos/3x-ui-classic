package service

import (
	"bytes"
	"context"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Opt-in only. Run inside a dedicated, network-isolated cgroup.
func TestSingScale(t *testing.T) {
	if os.Getenv("XUI_SCALE_200") != "1" || os.Getenv("SB_RELEASE") == "" {
		t.Skip("requires isolated Linux container and SB_RELEASE")
	}
	trustServiceDB(t)
	db := database.GetDB()
	m, err := coremgr.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	defer CollectSing()
	if err = m.Install(context.Background(), coremgr.SingBox, "1.14.12", &http.Client{Transport: singArchive{}}, false); err != nil {
		t.Fatal(err)
	}
	defer func() { singRuntime.Lock(); clear(singRuntime.state); singRuntime.Unlock() }()
	const n = 200
	data := bytes.Repeat([]byte("parallel"), 1024)
	up, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer up.Close()
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	proxies := make([]proxy.Dialer, n)
	for k := range n {
		in, u := singFixture(t, "mixed", map[string]any{}, singAllowPrivate)
		email := fmt.Sprintf("u%d@example.test", k)
		in.Settings = strings.NewReplacer("{\"clients\":", "{\"version\":\"1.14.12\",\"clients\":", u[0].Email, email, `"apiPort":19763`, fmt.Sprint(`"apiPort":`, 22000+k)).Replace(in.Settings)
		in.Protocol = model.SingBox
		in.Enable = true
		in.Port = 21000 + k
		in.UserId = 1
		in.Tag = fmt.Sprint("scale-", k)
		in.StreamSettings = "{}"
		in.Sniffing = "{}"
		in.ClientStats = []xray.ClientTraffic{{Email: email, Enable: true}}
		if e := db.Create(in).Error; e != nil {
			t.Fatal(e)
		}
		proxies[k], err = proxy.SOCKS5("tcp", fmt.Sprint("127.0.0.1:", in.Port), &proxy.Auth{User: email, Password: u[0].Password}, &net.Dialer{Timeout: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
	}
	usage := func(label string) {
		for _, file := range []string{"memory.current", "cpu.stat"} {
			b, _ := os.ReadFile("/sys/fs/cgroup/" + file)
			t.Log(label, file, strings.Split(string(b), "\n")[0])
		}
	}
	usage("baseline")
	start := time.Now()
	if e := syncSing(0, false); e != nil {
		t.Fatal(e)
	}
	t.Log("started", n, time.Since(start))
	usage("ready")

	connect := func(k int) net.Conn {
		c, e := proxies[k].Dial("tcp", up.Addr().String())
		if e != nil {
			t.Fatal("connect", k)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	transfer := func(c net.Conn, b []byte) bool {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, e := c.Write(data); e != nil {
			return false
		}
		_, e := io.ReadFull(c, b)
		return e == nil && bytes.Equal(data, b)
	}
	conns := make([]net.Conn, n)
	for k := range n {
		conns[k] = connect(k)
	}
	ready := make(chan struct{})
	var wg sync.WaitGroup
	counts := make([]int64, n)
	for k, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, len(data))
			<-ready
			deadline := time.Now().Add(45 * time.Second)
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for time.Now().Before(deadline) {
				if !transfer(c, buf) {
					t.Errorf("stream %d failed", k)
					return
				}
				counts[k] += int64(len(data))
				<-ticker.C
			}
		}()
	}
	usage("connected")
	close(ready)
	for range 4 {
		time.Sleep(8 * time.Second)
		ReconcileSing()
		var report activityReport
		report.AddSingFlows(1)
		if len(report.Rows) != n {
			t.Errorf("live streams %d", len(report.Rows))
		}
		usage("load")
	}
	wg.Wait()
	usage("transferred")
	ReconcileSing()
	rows, totals := CollectSing()
	if len(rows) != n || len(totals) != n {
		t.Fatal("missing counters", len(rows), len(totals))
	}
	bytesByTag := map[string]int64{}
	for _, r := range totals {
		if r.Up != r.Down {
			t.Fatal("asymmetric totals")
		}
		bytesByTag[r.Tag] = r.Down
	}
	var sum int64
	for _, r := range rows {
		var k int
		if _, e := fmt.Sscanf(r.Email, "u%d@example.test", &k); e != nil || counts[k] == 0 || r.Up != counts[k] || r.Down != counts[k] || bytesByTag[fmt.Sprint("scale-", k)] != counts[k] {
			t.Fatal("counter mismatch", k, r.Up, r.Down, counts[k])
		}
		sum += counts[k]
	}
	t.Log("verified bytes per direction", sum)
	if e := db.Model(&xray.ClientTraffic{}).Where("email=?", "u0@example.test").Updates(map[string]any{"down": counts[0], "up": counts[0], "total": counts[0] * 2}).Error; e != nil {
		t.Fatal(e)
	}
	ReconcileSing()
	b := make([]byte, len(data))
	if len(SingFlows(1)) != n-1 || transfer(conns[0], b) {
		t.Fatal("quota failed")
	}
	if c, e := proxies[0].Dial("tcp", up.Addr().String()); e == nil {
		c.Close()
		t.Fatal("quota bypass")
	}
	if dup, _ := CollectSing(); len(dup) != 0 {
		t.Fatal("double count")
	}
	if e := db.Model(&xray.ClientTraffic{}).Where("email=?", "u0@example.test").Update("total", 0).Error; e != nil {
		t.Fatal(e)
	}
	ReconcileSing()
	conns[0] = connect(0)
	for k, c := range conns {
		if !transfer(c, b) {
			t.Fatal("recovery", k)
		}
	}
	ReconcileSing()
	recovered, _ := CollectSing()
	if len(recovered) != n || len(SingFlows(1)) != n {
		t.Fatal("missing recovery")
	}
	for _, r := range recovered {
		if r.Up != int64(len(data)) || r.Down != int64(len(data)) {
			t.Fatal("post-recovery accounting")
		}
	}
	usage("recovered")
}
