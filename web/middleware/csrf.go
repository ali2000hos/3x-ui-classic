package middleware

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

const CSRFToken = "csrf_token"

// CSRF uses the signed session, including for the anonymous login page.
// Scripts presenting a bearer token without cookies don't use browser credentials.
func CSRF(basePath, sessionCookie string) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.FullPath()
		if path == "" {
			return
		}
		switch c.Request.Method {
		case http.MethodOptions, http.MethodHead:
			return
		case http.MethodGet:
			switch strings.TrimPrefix(path, basePath) {
			case "", "panel/", "panel/inbounds", "panel/settings", "panel/xray", "panel/api-docs":
			default:
				return
			}
			s := sessions.Default(c)
			token, _ := s.Get(CSRFToken).(string)
			if token == "" {
				b := make([]byte, 32)
				rand.Read(b)
				token = base64.RawURLEncoding.EncodeToString(b)
				s.Set(CSRFToken, token)
				if err := s.Save(); err != nil {
					c.AbortWithStatus(http.StatusInternalServerError)
					return
				}
			}
			c.Header("Cache-Control", "no-store")
			c.Set(CSRFToken, token)
			return
		}
		if _, err := c.Request.Cookie(sessionCookie); err == http.ErrNoCookie && strings.HasPrefix(path, basePath+"panel/api/") && strings.HasPrefix(c.GetHeader("Authorization"), "Bearer ") {
			return
		}
		expected, _ := sessions.Default(c).Get(CSRFToken).(string)
		if expected == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(c.GetHeader("X-CSRF-Token"))) != 1 {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Set(CSRFToken, expected)
	}
}
