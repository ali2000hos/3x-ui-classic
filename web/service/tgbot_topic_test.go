package service

import (
	"maps"
	"slices"
	"testing"
)

func TestParseAdminChats(t *testing.T) {
	ids, topics, err := parseAdminChats("123, -100200:42,-100300:1,-100200")
	if err != nil || !slices.Equal(ids, []int64{123, -100200, -100300}) || !maps.Equal(topics, map[int64]int{-100200: 42}) {
		t.Error(ids, topics, err)
	}
	if ids, _, err := parseAdminChats(""); err != nil || len(ids) != 0 {
		t.Error(ids, err)
	}
	for _, bad := range []string{"abc", "1:", "1:x", "1:0", "1:-2", "1:2,1:3"} {
		if _, _, err := parseAdminChats(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}
