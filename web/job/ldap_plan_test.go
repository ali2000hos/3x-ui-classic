package job

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// One entry per user, whatever the number of inbound tags.
func TestPlanLdapSync(t *testing.T) {
	create, enable, disable := planLdapSync(
		map[string]bool{"new": true, "gone": false, "off": true, "on": false, "same": true},
		map[string]*model.Client{"off": {}, "on": {Enable: true}, "same": {Enable: true}})
	if len(create) != 1 || create[0] != "new" || len(enable) != 1 || enable[0] != "off" || len(disable) != 1 || disable[0] != "on" {
		t.Error(create, enable, disable)
	}
}
