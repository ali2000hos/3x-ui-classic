package entity

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type SubFragment struct {
	Packets  string `json:"packets"`
	Length   string `json:"length"`
	Interval string `json:"interval"`
}

func (p SubProfile) validateTransport() error {
	if !slices.Contains([]string{"", "warp", "warp-pro", "wow"}, p.Warp) || p.Warp != "" && (p.Fragment != nil || p.Chain != "") {
		return fmt.Errorf("WARP profiles require warp, warp-pro or wow without fragment or chain")
	}
	if p.Chain != "" && (strings.TrimSpace(p.Chain) == "" || len(p.Chain) > 256 || strings.IndexFunc(p.Chain, unicode.IsControl) >= 0 || len(p.Inbounds) > 0 && !slices.Contains(p.Inbounds, p.Chain)) {
		return fmt.Errorf("choose a first hop from matching inbounds")
	}
	if f := p.Fragment; f != nil {
		valid := func(v string, min, max int) bool {
			a, b, ok := strings.Cut(v, "-")
			if !ok {
				b = a
			}
			x, e1 := strconv.Atoi(a)
			y, e2 := strconv.Atoi(b)
			return e1 == nil && e2 == nil && x >= min && y >= x && y <= max && a == strconv.Itoa(x) && b == strconv.Itoa(y)
		}
		if f.Packets != "tlshello" && !valid(f.Packets, 1, 65535) || !valid(f.Length, 1, 65535) || !valid(f.Interval, 0, 60000) {
			return fmt.Errorf("invalid fragment packets, length or interval")
		}
	}
	return nil
}
