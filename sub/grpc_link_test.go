package sub

import "testing"

// An API-created or imported inbound may leave optional gRPC keys out; one of those
// must not panic and take the whole subscription with it.
func TestGrpcLinkWithoutOptionalKeys(t *testing.T) {
	stream := map[string]any{"grpcSettings": map[string]any{}}
	params := map[string]string{}
	applyShareNetworkParams(stream, "grpc", params)
	applyVmessNetworkParams(stream, "grpc", map[string]any{})
	if params["serviceName"] != "" || params["mode"] != "" {
		t.Fatal(params)
	}
}

func TestVmessTcpWithoutHeaderKeepsNone(t *testing.T) {
	obj := map[string]any{"type": "none"}
	applyVmessNetworkParams(map[string]any{"tcpSettings": map[string]any{}}, "tcp", obj)
	if obj["type"] != "none" {
		t.Fatal(obj)
	}
}

func TestWebsocketALPNDropsH2(t *testing.T) {
	got := unmarshalStreamSettings(`{"network":"ws","tlsSettings":{"alpn":["h2","http/1.1"]}}`)
	if alpn := got["tlsSettings"].(map[string]any)["alpn"].([]any); len(alpn) != 1 || alpn[0] != "http/1.1" {
		t.Fatal(alpn)
	}
	kept := unmarshalStreamSettings(`{"network":"grpc","tlsSettings":{"alpn":["h2"]}}`)
	if len(kept["tlsSettings"].(map[string]any)["alpn"].([]any)) != 1 {
		t.Fatal(kept)
	}
}
