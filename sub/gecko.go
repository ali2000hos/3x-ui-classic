package sub

import (
	"strconv"
	"strings"
)

// geckoSizes reads salamander's packetSize ("512-1200"), which turns it into
// Hysteria's "gecko" obfuscation.
func geckoSizes(settings map[string]any) (lo, hi int, ok bool) {
	value, _ := settings["packetSize"].(string)
	from, to, found := strings.Cut(value, "-")
	lo, errLo := strconv.Atoi(from)
	hi, errHi := strconv.Atoi(to)
	return lo, hi, found && errLo == nil && errHi == nil && lo > 0 && hi >= lo && hi <= 2048
}
