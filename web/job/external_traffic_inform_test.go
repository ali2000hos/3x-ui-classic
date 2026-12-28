package job

import (
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestTrafficInformSumsBetweenPosts(t *testing.T) {
	var i trafficInform
	tick := func(at int, interval time.Duration) string {
		body, err := i.collect(time.Unix(int64(at), 3e6), interval,
			[]*xray.Traffic{{IsInbound: true, Tag: "in", Up: 1}},
			[]*xray.ClientTraffic{{Email: "a", Down: 2}})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if body := tick(100, 10*time.Second); body == "" {
		t.Fatal("the first tick posts at once")
	}
	// still sending: collect, do not post
	if body := tick(115, 10*time.Second); body != "" {
		t.Fatal("two posts in flight")
	}
	i.done()
	body := tick(120, 10*time.Second)
	if !strings.Contains(body, `"down":4`) || !strings.Contains(body, `"Up":2`) {
		t.Fatal("deltas not summed:", body)
	}
	i.done()
	if tick(125, 10*time.Second) != "" || tick(130, 10*time.Second) == "" {
		t.Fatal("interval not respected")
	}
	i.done()
	// no interval: every tick posts
	i.drop()
	for _, at := range []int{200, 205} {
		if body := tick(at, 0); !strings.Contains(body, `"down":2`) {
			t.Fatal("tick not posted:", body)
		}
		i.done()
	}
}

func TestTrafficInformEmptyListsStayArrays(t *testing.T) {
	var i trafficInform
	body, err := i.collect(time.Unix(1, 0), 0, nil, nil)
	if err != nil || string(body) != `{"clientTraffics":[],"inboundTraffics":[]}` {
		t.Fatal(string(body), err)
	}
}
