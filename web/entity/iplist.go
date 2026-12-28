package entity

import (
	"net/netip"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// ParseIPList reads a comma-separated list of addresses and CIDR networks. It
// returns every usable entry, and an error naming the first one that is not.
func ParseIPList(list string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	var firstErr error
	for entry := range strings.SplitSeq(list, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			var addr netip.Addr
			if addr, err = netip.ParseAddr(entry); err == nil {
				prefix = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
			}
		} else if addr := prefix.Addr(); addr.Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = common.NewError("not an IP address or CIDR:", entry)
			}
			continue
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, firstErr
}
