package sub

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"testing"
)

func TestSubscriptionClientCache(t *testing.T) {
	c := parsedClientCache{}
	in := &model.Inbound{Id: 1, Settings: `{"clients":[{"email":"old","enable":true}]}`}
	a, _ := c.read(in)
	b, _ := c.read(in)
	if &a[0] != &b[0] {
		t.Fatal("did not reuse parsed clients")
	}
	in.Settings = `{"clients":[{"email":"new","enable":false}]}`
	b, _ = c.read(in)
	if b[0].Email != "new" || b[0].Enable || a[0].Email != "old" {
		t.Fatal("stale or mutated clients")
	}
	for i := 1; i < 600; i++ {
		in.Id = i
		c.read(in)
	}
	if len(c.entries) > 256 || c.used > cacheBudget {
		t.Fatal("unbounded cache")
	}
}
