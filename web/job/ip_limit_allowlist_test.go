package job

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

func TestSplitAllowedIps(t *testing.T) {
	allowed, _ := entity.ParseIPList("10.0.0.0/24, 2001:db8::/32")
	ips := []IPWithTimestamp{{IP: "1.1.1.1"}, {IP: "10.0.0.7"}, {IP: "2001:db8::5"}, {IP: "::ffff:10.0.0.8"}, {IP: "10.0.1.1"}}
	limited, exempt := splitAllowedIps(ips, allowed)
	if len(limited) != 2 || limited[0].IP != "1.1.1.1" || limited[1].IP != "10.0.1.1" || len(exempt) != 3 {
		t.Fatalf("limited %v, exempt %v", limited, exempt)
	}
}
