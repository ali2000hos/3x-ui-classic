package entity

import (
	"strings"
	"testing"
)

func TestTrafficReportAddress(t *testing.T) {
	for uri, ok := range map[string]bool{"": true, "https://a.example/x": true, "a.example": false, "ftp://a": false, "http://": false} {
		err := (&AllSetting{ExternalTrafficInformEnable: true, ExternalTrafficInformURI: uri, WebPort: 1, SubPort: 2, WebBasePath: "/", TimeLocation: "UTC"}).CheckValid()
		if refused := err != nil && strings.Contains(err.Error(), "traffic report address"); refused == ok {
			t.Error(uri, err)
		}
	}
}
