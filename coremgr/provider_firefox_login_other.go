//go:build !linux

package coremgr

import (
	"context"
	"errors"
	"net/http"
)

func (m *Manager) startArmanLogin(context.Context) (string, *http.Client, string, func(), error) {
	return "", nil, "", nil, errors.New("Firefox sign-in requires Linux")
}
