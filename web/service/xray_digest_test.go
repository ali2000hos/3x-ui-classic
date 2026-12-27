package service

import (
	"strings"
	"testing"
)

func TestParseXrayDigest(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	got, err := parseXrayDigest([]byte("MD5= 1\nSHA2-256= " + sum + "\nSHA2-512= 2\n"))
	if err != nil || got != sum {
		t.Fatal(got, err)
	}
	if _, err := parseXrayDigest([]byte("<html>")); err == nil {
		t.Error("a page without a digest must be refused")
	}
}
