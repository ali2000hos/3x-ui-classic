package service

import (
	"strings"
	"testing"
)

func TestEnableClients(t *testing.T) {
	got, changed := enableClients(`{"clients":[{"email":"a","enable":false},{"email":"b","enable":false}]}`, []string{"a"})
	if !changed || strings.Count(got, `"enable": true`) != 1 || strings.Count(got, `"enable": false`) != 1 {
		t.Error(got)
	}
}
