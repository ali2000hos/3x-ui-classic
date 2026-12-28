package sub

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Variables of the remark template and the subscription title, after upstream's remark_vars.go.
var remarkVarRe = regexp.MustCompile(`\{\{([A-Z_]+)\}\}`)

const unlimitedMark = "∞"

type remarkVars struct {
	stats  xray.ClientTraffic
	now    time.Time // carries the zone dates are written in
	values map[string]string
}

// expand fills in the variables. A "|" separated part that has variables but no value in
// any of them is left out whole, so an unlimited client gets no "📊∞" decoration.
func (v remarkVars) expand(template string) string {
	var kept []string
	for _, part := range strings.Split(template, "|") {
		tokens, filled := 0, false
		out := remarkVarRe.ReplaceAllStringFunc(part, func(token string) string {
			tokens++
			value := v.value(token[2 : len(token)-2])
			filled = filled || (value != "" && value != unlimitedMark)
			return value
		})
		if tokens == 0 || filled {
			kept = append(kept, out)
		}
	}
	return strings.TrimSpace(strings.Join(kept, "|"))
}

func (v remarkVars) value(name string) string {
	st := v.stats
	used := st.Up + st.Down
	switch name {
	case "TRAFFIC_USED":
		return common.FormatTraffic(used)
	case "TRAFFIC_LEFT":
		if st.Total <= 0 {
			return unlimitedMark
		}
		return common.FormatTraffic(max(st.Total-used, 0))
	case "TRAFFIC_TOTAL":
		if st.Total <= 0 {
			return unlimitedMark
		}
		return common.FormatTraffic(st.Total)
	case "UP":
		return common.FormatTraffic(st.Up)
	case "DOWN":
		return common.FormatTraffic(st.Down)
	case "USAGE_PERCENTAGE":
		if st.Total <= 0 {
			return ""
		}
		// U+FF05: an ASCII percent becomes %25, which makes Happ drop the name
		return fmt.Sprintf("%.1f％", math.Min(float64(used)/float64(st.Total)*100, 100))
	case "DAYS_LEFT":
		if st.ExpiryTime == 0 {
			return unlimitedMark
		}
		// negative is a duration that starts on first use
		seconds := -st.ExpiryTime / 1000
		if st.ExpiryTime > 0 {
			seconds = st.ExpiryTime/1000 - v.now.Unix()
		}
		return strconv.FormatInt((max(seconds, 0)+86399)/86400, 10)
	case "TIME_LEFT":
		if st.ExpiryTime == 0 {
			return unlimitedMark
		}
		if st.ExpiryTime > 0 && st.ExpiryTime/1000 <= v.now.Unix() {
			return "0"
		}
		return strings.TrimSuffix(timeLeft(st.ExpiryTime, v.now.Unix()), "⏳")
	case "EXPIRE_DATE", "JALALI_EXPIRE_DATE":
		if st.ExpiryTime <= 0 {
			return ""
		}
		at := time.UnixMilli(st.ExpiryTime).In(v.now.Location())
		if name == "EXPIRE_DATE" {
			return at.Format("2006-01-02")
		}
		y, m, d := jalaliDate(at.Year(), int(at.Month()), at.Day())
		return fmt.Sprintf("%d/%02d/%02d", y, m, d)
	case "STATUS":
		return v.status()
	case "STATUS_EMOJI":
		return map[string]string{"active": "✅", "expired": "⏳", "depleted": "🚫", "disabled": "🚫"}[v.status()]
	}
	return v.values[name]
}

func (v remarkVars) status() string {
	st := v.stats
	switch {
	case !st.Enable:
		return "disabled"
	case st.ExpiryTime > 0 && st.ExpiryTime/1000 <= v.now.Unix():
		return "expired"
	case st.Total > 0 && st.Up+st.Down >= st.Total:
		return "depleted"
	}
	return "active"
}

// jalaliDate converts a Gregorian date to the Persian calendar (the jdf algorithm).
func jalaliDate(gy, gm, gd int) (int, int, int) {
	before := [12]int{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}
	leap := gy
	if gm > 2 {
		leap++
	}
	days := 355666 + 365*gy + (leap+3)/4 - (leap+99)/100 + (leap+399)/400 + gd + before[gm-1]
	jy := -1595 + 33*(days/12053)
	days %= 12053
	jy += 4 * (days / 1461)
	days %= 1461
	if days > 365 {
		jy += (days - 1) / 365
		days = (days - 1) % 365
	}
	if days < 186 {
		return jy, 1 + days/31, 1 + days%31
	}
	return jy, 7 + (days-186)/30, 1 + (days-186)%30
}

func (s *SubService) now() time.Time {
	if s.zone != nil {
		return time.Now().In(s.zone)
	}
	return time.Now()
}

// templateRemark names a link from the admin's template.
func (s *SubService) templateRemark(inbound *model.Inbound, email string, extra string) string {
	stats := xray.ClientTraffic{Enable: true}
	for _, row := range inbound.ClientStats {
		if row.Email == email {
			stats = row
			break
		}
	}
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	network, _ := stream["network"].(string)
	security, _ := stream["security"].(string)
	vars := remarkVars{stats: stats, now: s.now(), values: map[string]string{
		"EMAIL":     email,
		"INBOUND":   inbound.Remark,
		"HOST":      extra,
		"PROTOCOL":  strings.ToUpper(string(inbound.Protocol)),
		"TRANSPORT": network,
		"SECURITY":  strings.ToUpper(security),
	}}
	if out := vars.expand(s.remarkTemplate); out != "" {
		return out
	}
	return inbound.Remark
}

// expandTitle fills the variables of the subscription title, over all of its clients.
func (s *SubService) expandTitle(title, subId string) string {
	if !strings.Contains(title, "{{") {
		return title
	}
	rows := s.subClients(subId)
	var stats xray.ClientTraffic
	email, unlimited := "", false
	for i, row := range rows {
		if i == 0 {
			email, stats.ExpiryTime = row.Email, row.ExpiryTime
		} else if row.ExpiryTime != stats.ExpiryTime {
			stats.ExpiryTime = 0
		}
		stats.Up += row.Up
		stats.Down += row.Down
		stats.Total += row.Total
		unlimited = unlimited || row.Total <= 0
		stats.Enable = stats.Enable || row.Enable
	}
	if unlimited {
		stats.Total = 0
	}
	return remarkVars{stats: stats, now: s.now(), values: map[string]string{"EMAIL": email, "SUB_ID": subId}}.expand(title)
}
