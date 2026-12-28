package service

import (
	"testing"

	"github.com/shirou/gopsutil/v4/net"
)

func TestSumPublicInterfaces(t *testing.T) {
	total := sumPublicInterfaces([]net.IOCountersStat{
		{Name: "lo", BytesSent: 100}, {Name: "eth0", BytesSent: 5, BytesRecv: 7},
		{Name: "veth12", BytesSent: 100}, {Name: "docker0", BytesRecv: 100},
	})
	if total.BytesSent != 5 || total.BytesRecv != 7 {
		t.Error(total.BytesSent, total.BytesRecv)
	}
}
