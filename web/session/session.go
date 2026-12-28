// Package session provides session management utilities for the 3x-ui web panel.
// It handles user authentication state, login sessions, and session storage using Gin sessions.
package session

import (
	"encoding/gob"
	"net/http"
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

const (
	loginUserKey = "LOGIN_USER"
	// CookieName is the name of the panel's session cookie.
	CookieName = "3x-ui"
	// gin context: who this request acts as, looked up once
	requestUserKey = "REQUEST_USER"
	loginEpochKey  = "LOGIN_EPOCH"
	// settings row, absent until the first revocation so that upgrades end no session
	epochSetting = "sessionEpoch"
)

func init() {
	gob.Register(model.User{})
}

// SetLoginUser stores the authenticated user in the session and persists it.
// gin-contrib/sessions does not auto-save; callers that forget Save() leave
// the cookie out of sync with server state — this helper avoids that pitfall.
func SetLoginUser(c *gin.Context, user *model.User) error {
	if user == nil {
		return nil
	}
	s := sessions.Default(c)
	epoch, err := currentEpoch()
	if err != nil {
		return err
	}
	s.Set(loginUserKey, *user)
	s.Set(loginEpochKey, epoch)
	c.Set(requestUserKey, user)
	return s.Save()
}

// SetAPIUser lets a request that carries an API token act as user, for this request only.
func SetAPIUser(c *gin.Context, user *model.User) {
	c.Set(requestUserKey, user)
}

// GetLoginUser retrieves the authenticated user from the session.
// Returns nil if no user is logged in or if the session data is invalid.
func GetLoginUser(c *gin.Context) *model.User {
	if user, ok := c.Get(requestUserKey); ok {
		u, _ := user.(*model.User)
		return u
	}
	s := sessions.Default(c)
	obj := s.Get(loginUserKey)
	if obj == nil {
		return nil
	}
	user, ok := obj.(model.User)
	if !ok {
		// Stale or incompatible session payload — wipe and persist immediately
		// so subsequent requests don't keep hitting the same broken cookie.
		s.Delete(loginUserKey)
		if err := s.Save(); err != nil {
			logger.Warning("session: failed to drop stale user payload:", err)
		}
		return nil
	}
	revoked, err := stale(s, user)
	if err != nil {
		logger.Warning("session: cannot verify the session:", err)
		return nil
	}
	if revoked {
		return nil
	}
	c.Set(requestUserKey, &user)
	return &user
}

// stale reports a session opened under other credentials or before the last revocation.
func stale(s sessions.Session, user model.User) (bool, error) {
	stored := &model.User{}
	err := database.GetDB().Where("id = ?", user.Id).First(stored).Error
	if database.IsNotFound(err) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	epoch, err := currentEpoch()
	if err != nil {
		return false, err
	}
	seen, _ := s.Get(loginEpochKey).(int64)
	return stored.Username != user.Username || stored.Password != user.Password || seen != epoch, nil
}

func currentEpoch() (int64, error) {
	row := &model.Setting{}
	err := database.GetDB().Where("key = ?", epochSetting).First(row).Error
	if database.IsNotFound(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	return strconv.ParseInt(row.Value, 10, 64)
}

// RevokeAll ends every session opened so far.
func RevokeAll() error {
	epoch, err := currentEpoch()
	if err != nil {
		return err
	}
	row := &model.Setting{}
	err = database.GetDB().Where("key = ?", epochSetting).First(row).Error
	if err != nil && !database.IsNotFound(err) {
		return err
	}
	row.Key, row.Value = epochSetting, strconv.FormatInt(epoch+1, 10)
	return database.GetDB().Save(row).Error
}

// IsLogin checks if a user is currently authenticated in the session.
func IsLogin(c *gin.Context) bool {
	return GetLoginUser(c) != nil
}

// ClearSession invalidates the session and tells the browser to drop the cookie.
// The cookie attributes (Path/HttpOnly/SameSite) must mirror those used when
// the cookie was created or browsers will keep it.
func ClearSession(c *gin.Context) error {
	c.Set(requestUserKey, (*model.User)(nil))
	s := sessions.Default(c)
	s.Clear()
	cookiePath := c.GetString("base_path")
	if cookiePath == "" {
		cookiePath = "/"
	}
	s.Options(sessions.Options{
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	if err := s.Save(); err != nil {
		return err
	}
	// a cookie left from before the base path was changed would keep the login alive
	if cookiePath != "/" {
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     CookieName,
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}
	return nil
}
