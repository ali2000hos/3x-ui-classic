package xray

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/destination"

	statsService "github.com/xtls/xray-core/app/stats/command"
)

// GetOnlineIPs returns the source addresses of every live connection, per client email.
// The time is that of the newest connection from the address. It needs statsUserOnline
// in the policy; an older core answers Unimplemented.
func (x *XrayAPI) GetOnlineIPs() (map[string]map[string]int64, error) {
	if x.StatsServiceClient == nil {
		return nil, errNotConnected
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := (*x.StatsServiceClient).GetUsersStats(ctx, &statsService.GetUsersStatsRequest{})
	if err != nil {
		return nil, err
	}
	users := make(map[string]map[string]int64, len(resp.GetUsers()))
	for _, user := range resp.GetUsers() {
		email, _ := destination.Split(user.GetEmail())
		for _, entry := range user.GetIps() {
			ip := onlineIP(entry.GetIp())
			if ip == "" || email == "" {
				continue
			}
			if users[email] == nil {
				users[email] = map[string]int64{}
			}
			users[email][ip] = max(users[email][ip], entry.GetLastSeen())
		}
	}
	return users, nil
}

// onlineIP gives the address as the access log writes it: the core brackets IPv6,
// and only a real, non-loopback address may reach fail2ban.
func onlineIP(address string) string {
	ip, err := netip.ParseAddr(strings.Trim(address, "[]"))
	if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}
