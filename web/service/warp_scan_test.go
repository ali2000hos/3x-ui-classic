package service

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type traceAnswer string

func (a traceAnswer) RoundTrip(*http.Request) (*http.Response, error) {
	code, body, _ := strings.Cut(string(a), " ")
	if code == "" {
		return nil, errors.New("no answer")
	}
	status := http.StatusOK
	if code != "200" {
		status = http.StatusForbidden
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// Only an answer that came through WARP counts, not any page that answers.
func TestWarpTrace(t *testing.T) {
	for answer, want := range map[string]string{
		"200 fl=1\nip=104.28.0.1\nwarp=on\n":   "104.28.0.1",
		"200 fl=1\nip=104.28.0.1\nwarp=plus\n": "104.28.0.1",
		"200 fl=1\nip=192.0.2.1\nwarp=off\n":   "",
		"200 <html>blocked</html>":             "",
		"403 fl=1\nip=104.28.0.1\nwarp=on\n":   "",
		"":                                     "",
	} {
		ip, err := warpTrace(t.Context(), &http.Client{Transport: traceAnswer(answer)})
		if ip != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", answer, ip, err)
		}
	}
}

func TestWarpCandidates(t *testing.T) {
	settings := `{"secretKey":"k","peers":[{"publicKey":"p","endpoint":"old:1"}]}`
	list := warpCandidates(0, "random", warpMainPorts)
	out := warpOutbounds(settings, list)
	if len(out) != len(warpScanNets) {
		t.Fatal(len(out))
	}
	seen := map[string]bool{}
	for i, o := range out {
		endpoint := o["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)["endpoint"].(string)
		if endpoint != list[i].Endpoint || seen[endpoint] || o["streamSettings"] == nil {
			t.Error("each candidate needs its own copy and the mask:", o)
		}
		seen[endpoint] = true
	}
	if warpOutbounds(settings, warpCandidates(1, "", warpOtherPorts))[0]["streamSettings"] != nil {
		t.Error("a plain round has no mask")
	}
	if findWarpOutbound(`{"outbounds":[{"tag":"warp","protocol":"wireguard","settings":{"peers":[]}}]}`) != nil {
		t.Error("an outbound without a peer cannot be used")
	}
}
