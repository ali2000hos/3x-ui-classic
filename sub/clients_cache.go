package sub

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// Only immutable, parsed client settings are shared. Traffic and eligibility
// still come from the current request. Never key by id alone: a restore can
// reuse an id with different secrets and old credentials must stop immediately.
type parsedClientCache struct {
	sync.Mutex
	entries map[int]parsedClients
	used    int
}
type parsedClients struct {
	raw     string
	clients []model.Client
	size    int
}

var subscriptions parsedClientCache

const cacheBudget = 16 << 20

// Callers must never mutate the returned slice or any nested field.
func subscriptionClients(in *model.Inbound) ([]model.Client, error) {
	return subscriptions.read(in)
}
func (c *parsedClientCache) read(in *model.Inbound) ([]model.Client, error) {
	if in.Id <= 0 || len(in.Settings) > cacheBudget {
		return (&service.InboundService{}).GetClients(in)
	}
	c.Lock()
	entry, ok := c.entries[in.Id]
	c.Unlock()
	if ok && entry.raw == in.Settings {
		return entry.clients, nil
	}
	clients, err := (&service.InboundService{}).GetClients(in)
	if err != nil {
		return nil, err
	}
	// Include an allowance for struct storage even for tiny JSON objects.
	size := len(in.Settings)*2 + len(clients)*512
	if size > cacheBudget {
		return clients, nil
	}
	c.Lock()
	defer c.Unlock()
	c.used -= c.entries[in.Id].size
	delete(c.entries, in.Id)
	if c.entries == nil || len(c.entries) >= 256 || c.used+size > cacheBudget {
		c.entries = make(map[int]parsedClients)
		c.used = 0
	}
	c.entries[in.Id] = parsedClients{in.Settings, clients, size}
	c.used += size
	return clients, nil
}
