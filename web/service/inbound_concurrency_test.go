package service

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Two writers of one inbound's client list must not lose each other's client.
func TestConcurrentClientAdds(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Protocol: model.VLESS, Tag: "a", Settings: `{"clients":[]}`})

	s := &InboundService{}
	const writers = 20
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			settings := fmt.Sprintf(`{"clients":[{"id":"id%d","email":"e%d","enable":false}]}`, i, i)
			if _, err := s.AddInboundClient(&model.Inbound{Id: 1, Settings: settings}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	inbound, err := s.GetInbound(1)
	if err != nil {
		t.Fatal(err)
	}
	if clients, _ := s.GetClients(inbound); len(clients) != writers {
		t.Fatal("clients kept:", len(clients), "of", writers)
	}
}
