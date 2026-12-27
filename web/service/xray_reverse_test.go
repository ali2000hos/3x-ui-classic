package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestDropLegacyReverse(t *testing.T) {
	for in, want := range map[string]string{
		`{"bridges":[{"tag":"b","domain":"d"}]}`: "",
		`{}`:   "",
		`null`: "null",
		"":     "",
	} {
		config := &xray.Config{Reverse: []byte(in)}
		dropLegacyReverse(config)
		if got := string(config.Reverse); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
