package xray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentSnapshots(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snapshot.json")
	p := NewTestProcess(&Config{}, file)
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			cfg := &Config{InboundConfigs: []InboundConfig{{Port: 8080 + i}}}
			if err := p.Applied(cfg); err != nil {
				t.Error(err)
			}
			p.SetOnlineClients([]string{"client"})
			p.GetOnlineClients()
			p.GetConfig()
			if data, err := os.ReadFile(file); err != nil || !json.Valid(data) {
				t.Error("partial configuration", err)
			}
		})
	}
	wg.Wait()
}
