package service

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// The core crashes on the first connection to a REALITY inbound that has TCP masks: the
// mask wraps the connection, and REALITY expects the bare socket (XTLS/Xray-core#6453).

// dropRealityFinalMask removes the TCP masks of a REALITY stream and reports whether it
// had any. UDP masks and QUIC parameters stay.
func dropRealityFinalMask(stream map[string]any) bool {
	finalmask, _ := stream["finalmask"].(map[string]any)
	tcp, _ := finalmask["tcp"].([]any)
	if stream["security"] != "reality" || len(tcp) == 0 {
		return false
	}
	delete(finalmask, "tcp")
	if len(finalmask) == 0 {
		delete(stream, "finalmask")
	}
	return true
}

// withoutRealityFinalMask is dropRealityFinalMask for stored stream settings.
func withoutRealityFinalMask(streamSettings string) string {
	var stream map[string]any
	if json.Unmarshal([]byte(streamSettings), &stream) != nil || !dropRealityFinalMask(stream) {
		return streamSettings
	}
	out, err := json.MarshalIndent(stream, "", "  ")
	if err != nil {
		return streamSettings
	}
	return string(out)
}

func checkRealityFinalMask(streamSettings string) error {
	if withoutRealityFinalMask(streamSettings) == streamSettings {
		return nil
	}
	return common.NewError("Xray cannot run Final Mask TCP masks with REALITY: remove the masks or change the security")
}
