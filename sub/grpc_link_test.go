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
