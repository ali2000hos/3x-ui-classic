package service

import "testing"

func TestCheckCertificates(t *testing.T) {
	missing := `{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/nonexistent.crt","keyFile":"/nonexistent.key"}]}}`
	if checkCertificates("", missing) == nil {
		t.Error("missing files accepted")
	}
	if checkCertificates("", `{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"","keyFile":""}]}}`) == nil {
		t.Error("empty certificate accepted")
	}
	for name, stream := range map[string]string{
		"unchanged": missing,
		"reality":   `{"security":"reality"}`,
		"no list":   `{"security":"tls","tlsSettings":{}}`,
		"authority": `{"security":"tls","tlsSettings":{"certificates":[{"usage":"verify","certificate":["x"]}]}}`,
	} {
		old := ""
		if name == "unchanged" {
			old = missing
		}
		if err := checkCertificates(old, stream); err != nil {
			t.Error(name, err)
		}
	}
}
