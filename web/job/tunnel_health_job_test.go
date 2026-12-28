package job

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

func TestTunnelHealthJob(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	t.Setenv("XUI_TUNNEL_HEALTH_MONITOR", "")
	if NewTunnelHealthJob() != nil {
		t.Fatal("on without the variable")
	}

	status := http.StatusBadGateway
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer server.Close()
	t.Setenv("XUI_TUNNEL_HEALTH_MONITOR", "true")
	t.Setenv("XUI_TUNNEL_HEALTH_URL", server.URL)
	j := NewTunnelHealthJob()
	restarts := 0
	j.restart = func() error { restarts++; return nil }

	j.Run()
	j.Run()
	status = http.StatusOK
	j.Run() // a success starts the count again
	status = http.StatusBadGateway
	j.Run()
	j.Run()
	if restarts != 0 {
		t.Fatal("restarted early", restarts)
	}
	j.Run()
	if restarts != 1 {
		t.Fatal("no restart at the threshold", restarts)
	}
	for range 5 {
		j.Run()
	}
	if restarts != 1 {
		t.Fatal("restarted during the cooldown", restarts)
	}
	j.lastRecovery = time.Now().Add(-time.Hour)
	j.Run()
	if restarts != 2 {
		t.Fatal("no restart after the cooldown", restarts)
	}
}
