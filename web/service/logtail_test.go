package service

import (
	"strings"
	"testing"
)

func TestEachLineSkipsOversized(t *testing.T) {
	var got []string
	input := "a\n" + strings.Repeat("x", 200*1024) + "\nb\n"
	if err := eachLine(strings.NewReader(input), func(s string) { got = append(got, s) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a,b" {
		t.Errorf("got %d lines", len(got))
	}
}
