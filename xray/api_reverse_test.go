package xray

import "testing"

// the shape of model.ClientReverse, which cannot be imported here
type typedReverse struct {
	Tag string `json:"tag"`
}

func TestReverseTag(t *testing.T) {
	for _, value := range []any{map[string]any{"tag": "p"}, &typedReverse{Tag: "p"}} {
		if got := reverseTag(value); got != "p" {
			t.Errorf("%#v: got %q", value, got)
		}
	}
	for _, value := range []any{nil, (*typedReverse)(nil)} {
		if got := reverseTag(value); got != "" {
			t.Errorf("%#v: got %q", value, got)
		}
	}
}
