package sub

import "encoding/json"

// xdriveMux drops xudpProxyUDP443 "skip" for XDRIVE: it sends QUIC around the multiplexed
// connection, XDRIVE has no other one, and the core refuses the outbound.
func xdriveMux(streamSettings, mux json.RawMessage) json.RawMessage {
	var stream struct{ Network, Method string }
	var fields map[string]any
	if json.Unmarshal(streamSettings, &stream) != nil || (stream.Network != "xdrive" && stream.Method != "xdrive") ||
		json.Unmarshal(mux, &fields) != nil || fields["xudpProxyUDP443"] != "skip" {
		return mux
	}
	delete(fields, "xudpProxyUDP443")
	out, err := json.Marshal(fields)
	if err != nil {
		return mux
	}
	return out
}
