package coremgr

import (
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestExpressLocations(t *testing.T) {
	body := `<tr class="multiple-cluster" data-server-location="USA"></tr>
    <tr class="single-cluster" data-server-location="USA - St. Louis"></tr>
    <tr data-server-location=" Côte d&#39;Ivoire" class="country single-cluster"></tr>
    <tr class="single-cluster" data-server-location="USA - St. Louis"></tr>
    <tr class="single-cluster" data-server-location="&lt;img src=x&gt;"></tr>
    <script><tr class="single-cluster" data-server-location="Fake"></tr></script>`
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != "https://www.expressvpn.com/vpn-server" || len(r.Header) != 0 || r.Body != nil {
			t.Fatal("unexpected ExpressVPN request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	list, err := ListExpressRelays(t.Context(), client)
	if err != nil || strings.Join(list, ",") != "Côte d'Ivoire,USA - St. Louis" {
		t.Fatal(list, err)
	}
	body = "<html>Login required</html>"
	if _, err := ListExpressRelays(t.Context(), client); err == nil {
		t.Fatal("accepted missing directory")
	}
	if file := os.Getenv("EXPRESSVPN_CATALOG"); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		body = string(raw)
		list, err = ListExpressRelays(t.Context(), client)
		if err != nil || len(list) < 100 {
			t.Fatal(len(list), err)
		}
		t.Log("public ExpressVPN app locations", len(list))
	}
}
