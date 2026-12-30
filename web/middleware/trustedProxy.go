package middleware

import (
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/clientip"

	"github.com/gin-gonic/gin"
)

// ClientIPKey holds the address limiters count by. A visitor cannot forge it: forwarded
// headers count only when the connection comes from a listed proxy.
const ClientIPKey = "client_ip"

// UnlimitedKey is set for connections the limits skip: from this machine itself, either an
// SSH tunnel (no forwarded headers) or a local proxy missing from the list, which would put
// everyone, the admin too, in one bucket. It is decided by the connection, never by headers
// a visitor could send.
const UnlimitedKey = "unlimited"

// unlistedProxyKey is set when such a connection carries forwarded headers: a proxy, not a tunnel.
const unlistedProxyKey = "unlisted_proxy"

var limitSkipped atomic.Bool

// LimitSkipped notes a request that a limit (on says there is one) did not count because its
// proxy is not listed. It reports whether that happened since the server started.
func LimitSkipped(c *gin.Context, on bool) bool {
	if on && c.GetBool(unlistedProxyKey) && limitSkipped.CompareAndSwap(false, true) {
		logger.Warning("the login and subscription limits have no effect: visitors come through a reverse proxy on this server that is not in Trusted proxies")
	}
	return limitSkipped.Load()
}

// TrustedProxies applies the admin's proxy list. With an empty list the headers are left
// as they came, which is how the panel always read them. With a list, they are dropped
// from everyone else, and X-Real-IP from a listed proxy is rewritten to the visitor.
func TrustedProxies(list string) gin.HandlerFunc {
	limitSkipped.Store(false) // the servers start again with the admin's new list
	return func(c *gin.Context) {
		h := c.Request.Header
		ip := clientip.Resolve(c.Request.RemoteAddr, h.Get("X-Real-IP"), h.Get("X-Forwarded-For"), list)
		c.Set(ClientIPKey, ip)
		peer, ok := clientip.Parse(c.Request.RemoteAddr)
		listed := ok && clientip.Trusted(peer, list)
		forwarded := h.Get("X-Real-IP") != "" || h.Get("X-Forwarded-For") != ""
		c.Set(UnlimitedKey, ok && peer.IsLoopback() && (!listed || !forwarded))
		c.Set(unlistedProxyKey, ok && peer.IsLoopback() && !listed && forwarded)
		if list != "" {
			if listed {
				h.Set("X-Real-IP", ip)
				h.Del("X-Forwarded-For")
			} else {
				for _, name := range []string{"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
					h.Del(name)
				}
			}
		}
		c.Next()
	}
}
