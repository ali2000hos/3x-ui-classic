package service

import "github.com/mhsanaei/3x-ui/v2/xray"

// renewalsLeft is true for a client that may still be renewed automatically.
const renewalsLeft = "(coalesce(reset_max, 0) <= 0 or coalesce(reset_count, 0) < reset_max)"

// catchUpRenewal moves an expired cutoff forward one period at a time until it is in the
// future or the client's allowance is used up, and says how many periods that took.
func catchUpRenewal(traffic *xray.ClientTraffic, now int64) (int64, int) {
	expiry, renewals := traffic.ExpiryTime, 0
	for expiry < now && (traffic.ResetMax <= 0 || traffic.ResetCount+renewals < traffic.ResetMax) {
		next := expiry + int64(traffic.Reset)*86400000
		if next <= expiry { // never spin while holding the traffic writer
			break
		}
		expiry = next
		renewals++
	}
	return expiry, renewals
}
