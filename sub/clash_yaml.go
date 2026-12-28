package sub

import (
	"regexp"
	"strings"
)

// quotedString reaches a YAML parser as a string whatever it looks like.
type quotedString string

func (s quotedString) MarshalYAML() ([]byte, error) {
	return []byte("'" + strings.ReplaceAll(string(s), "'", "''") + "'"), nil
}

// The encoder leaves some numeric look-alikes bare: a REALITY short id such as
// "1e5" is then read as a number and the client drops the whole subscription.
var numberLike = regexp.MustCompile(`^[-+]?(?:[0-9][0-9_]*(?:\.[0-9]*)?(?:[eE][-+]?[0-9]+)?|\.[0-9]+(?:[eE][-+]?[0-9]+)?|\.(?:inf|Inf|INF|nan|NaN|NAN))$`)

// quoteNumberLike wraps the strings in v that would not survive as strings.
func quoteNumberLike(v any) any {
	switch value := v.(type) {
	case string:
		if numberLike.MatchString(value) {
			return quotedString(value)
		}
	case map[string]any:
		for k, item := range value {
			value[k] = quoteNumberLike(item)
		}
	case []map[string]any:
		for _, item := range value {
			quoteNumberLike(item)
		}
	case []any:
		for i, item := range value {
			value[i] = quoteNumberLike(item)
		}
	case []string:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = quoteNumberLike(item)
		}
		return out
	}
	return v
}
