package entity

import (
	"fmt"
	"testing"
)

func TestParseIPList(t *testing.T) {
	got, err := ParseIPList(" 10.1.2.3, 192.168.5.9/24 ,, 2001:db8::1, ::ffff:1.2.3.4")
	want := "[10.1.2.3/32 192.168.5.0/24 2001:db8::1/128 1.2.3.4/32]"
	if err != nil || fmt.Sprint(got) != want {
		t.Fatalf("got %v, %v", got, err)
	}
	got, err = ParseIPList("office, 10.0.0.1, 1.2.3.0/33")
	if err == nil || len(got) != 1 {
		t.Fatalf("bad entries must be reported and skipped: %v, %v", got, err)
	}
}
