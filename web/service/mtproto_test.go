package service

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestMTProtoInstancesLeaveOutSpentClients(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()

	a, b := mtprotoSecretFor(`{"fakeTlsDomain":"example.com"}`), mtprotoSecretFor(`{}`)
	if !mtproto.ValidSecret(a) || !mtproto.ValidSecret(b) || a == b {
		t.Fatal("bad secrets", a, b)
	}
	settings := `{"clients":[{"id":"` + a + `","email":"a","enable":true},{"id":"` + b + `","email":"b","enable":true}]}`
	if err := checkInboundSettings(model.MTProto, "", settings); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"clients":[{"id":"abc"}]}`, `{"routeThroughXray":true,"clients":[]}`} {
		if checkInboundSettings(model.MTProto, "", bad) == nil {
			t.Error("accepted", bad)
		}
	}

	db := database.GetDB()
	inbound := &model.Inbound{Tag: "inbound-443", Port: 443, Enable: true, Protocol: model.MTProto, Settings: settings,
		ClientStats: []xray.ClientTraffic{{Email: "a", Enable: true}, {Email: "b", Enable: false}}}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatal(err)
	}
	instances, err := mtprotoInstances()
	if err != nil || len(instances) != 1 || len(instances[0].Secrets) != 1 || instances[0].Secrets["a"] != a {
		t.Fatalf("%+v %v", instances, err)
	}
	if err := db.Model(inbound).Update("enable", false).Error; err != nil {
		t.Fatal(err)
	}
	if instances, _ := mtprotoInstances(); len(instances) != 0 {
		t.Fatalf("a disabled inbound still runs: %+v", instances)
	}
}

type telemtRelease struct {
	calls   atomic.Int32
	archive []byte
}

func (r *telemtRelease) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls.Add(1)
	if r.archive == nil {
		return nil, errors.New("offline")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(r.archive))}, nil
}

// An upgrade from the panel that ran its own Telegram program has inbounds and no
// Telemt version.
func TestMTProtoInstallsTelemtAfterUpgrade(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", root)
	if err := database.InitDB(filepath.Join(root, "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	if err := OpenCores(); err != nil {
		t.Fatal(err)
	}
	defer StopCores()
	m, _ := Cores()
	release, was := &telemtRelease{}, egressTransport
	defer func() { egressTransport = was }()
	egressTransport = &http.Transport{}
	egressTransport.RegisterProtocol("https", release)
	telegramSetup.retry, telegramSetup.told = time.Time{}, ""
	mtproto.Default.Open()
	defer mtproto.Default.StopAll()
	idle := func() {
		t.Helper()
		for range 600 {
			telegramLock.Lock()
			busy := telegramSetup.busy
			telegramLock.Unlock()
			if !busy {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the download never ended")
	}
	warnings := func(text string) (n int) {
		for _, line := range logger.GetLogs(1000, "warning") {
			if strings.Contains(line, text) {
				n++
			}
		}
		return n
	}

	ReconcileMTProto()
	idle()
	if release.calls.Load() != 0 {
		t.Fatal("downloaded without an inbound")
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	secret := mtprotoSecretFor(`{}`)
	inbound := &model.Inbound{Tag: "inbound-tg", Listen: "127.0.0.1", Port: port, Enable: true, Protocol: model.MTProto,
		Settings: `{"clients":[{"id":"` + secret + `","email":"a","enable":true}]}`}
	if err := database.GetDB().Create(inbound).Error; err != nil {
		t.Fatal(err)
	}

	if !m.TelegramAvailable() {
		before := warnings("no release for this platform")
		ReconcileMTProto()
		ReconcileMTProto()
		idle()
		if release.calls.Load() != 0 || warnings("no release for this platform") != before+1 {
			t.Fatal("an unsupported platform needs one warning and no download")
		}
		return
	}

	if err := m.SelectTelegram(""); err != nil {
		t.Fatal(err)
	}
	before := warnings("turned off in Core Manager")
	ReconcileMTProto()
	ReconcileMTProto()
	idle()
	if release.calls.Load() != 0 || warnings("turned off in Core Manager") != before+1 {
		t.Fatal("Telemt was turned off by the administrator")
	}
	if err := os.Remove(filepath.Join(root, "cores", "telemt.version")); err != nil {
		t.Fatal(err)
	}
	if err := m.SetMaintenance("telemt", true); err != nil {
		t.Fatal(err)
	}
	ReconcileMTProto()
	idle()
	if release.calls.Load() != 0 {
		t.Fatal("downloaded during maintenance")
	}
	if err := m.SetMaintenance("telemt", false); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		ReconcileMTProto()
		idle()
	}
	if n := release.calls.Load(); n != 1 {
		t.Fatalf("%d downloads, want one until the delay has passed", n)
	}

	if os.Getenv("TELEMT_TEST_BINARY") == "" || runtime.GOARCH != "arm64" {
		t.Skip("no local release fixture")
	}
	archive, err := os.ReadFile("/t/telemt-aarch64-linux-musl.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	release.archive = archive
	telegramSetup.retry = time.Time{}
	ReconcileMTProto()
	idle()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for range 300 {
		time.Sleep(100 * time.Millisecond)
		if c, err := net.Dial("tcp", address); err == nil {
			c.Close()
			return
		}
	}
	t.Fatal("the inbound did not come back")
}
