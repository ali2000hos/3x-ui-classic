package service

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestPrivateEgressPolicy(t *testing.T) {
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "false")
	if externalTransport(nil) != http.DefaultTransport {
		t.Fatal("default changed")
	}
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "true")
	for _, address := range []string{"127.0.0.1", "10.0.1.2", "[::1]", "[::ffff:192.168.10.1]", "169.254.169.254", "100.64.0.1", "[fd12::3]"} {
		request, err := http.NewRequest("GET", "https://"+address+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = externalTransport(nil).RoundTrip(request); !errors.Is(err, ErrCustomGeoSSRFBlocked) {
			t.Errorf("address %s: %v", address, err)
		}
	}
	if ip, err := publicDestination(context.Background(), "1.1.1.1"); ip != "1.1.1.1" || err != nil {
		t.Fatal(ip, err)
	}
}
