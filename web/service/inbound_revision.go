package service

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Ignore live counters. A form must still notice client, protocol and policy
// changes made by another writer since it opened.
func inboundRevision(in model.Inbound) string {
	in.Up, in.Down, in.AllTime, in.LastTrafficResetTime = 0, 0, 0, 0
	in.ClientStats = nil
	in.Revision = ""
	h := sha256.New()
	_ = json.NewEncoder(h).Encode(in)
	return fmt.Sprintf("%x", h.Sum(nil))
}
