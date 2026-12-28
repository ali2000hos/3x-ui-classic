package middleware

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// Security adds HSTS and, when protect is on, the browser hardening headers and the refusal
// of requests another site makes a signed-in browser send. Browsers say where a request came from in Sec-Fetch-Site (on
// HTTPS and localhost), whatever a reverse proxy does to Host; scripts send no such header.
// The session cookie is SameSite=Lax, which covers browsers that stay silent.
// hstsDays is sent only over the panel's own TLS; behind a proxy that is the proxy's header.
// No includeSubDomains: the panel does not speak for other names.
func Security(hstsDays int, protect bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		if hstsDays > 0 && c.Request.TLS != nil {
			c.Header("Strict-Transport-Security", "max-age="+strconv.Itoa(hstsDays*86400))
		}
		if !protect {
			c.Next()
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "SAMEORIGIN")
		c.Header("Referrer-Policy", "same-origin")
		// no script-src: Vue 2 compiles templates with eval and the pages have inline scripts
		c.Header("Content-Security-Policy", "object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'")
		changes := c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead &&
			c.Request.Method != http.MethodOptions
		if site := c.GetHeader("Sec-Fetch-Site"); changes && (strings.EqualFold(site, "cross-site") || strings.EqualFold(site, "same-site")) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Next()
	}
}
