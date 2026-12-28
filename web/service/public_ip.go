package service

import (
	"strings"
	"time"
)

var (
	publicIPv4Services = []string{
		"https://api4.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://v4.api.ipinfo.io/ip",
		"https://ipv4.myexternalip.com/raw",
		"https://4.ident.me",
		"https://check-host.net/ip",
	}
	publicIPv6Services = []string{
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
		"https://v6.api.ipinfo.io/ip",
		"https://ipv6.myexternalip.com/raw",
		"https://6.ident.me",
	}
	// a variable so tests need no network
	lookupPublicIP = getPublicIP
)

type publicIPOptions struct {
	override4, override6 string // shown instead of looking up
	noIPv6               bool
	refresh              time.Duration // 0 keeps the first answer
}

func (s *ServerService) publicIPOptions() publicIPOptions {
	var o publicIPOptions
	o.override4, _ = s.settingService.getString("publicIpv4Override")
	o.override6, _ = s.settingService.getString("publicIpv6Override")
	o.override4, o.override6 = strings.TrimSpace(o.override4), strings.TrimSpace(o.override6)
	o.noIPv6, _ = s.settingService.getBool("publicIpv6Disabled")
	minutes, _ := s.settingService.getInt("publicIpRefreshMinutes")
	o.refresh = time.Duration(minutes) * time.Minute
	return o
}

func firstPublicIP(services []string) string {
	ip := "N/A"
	for _, service := range services {
		if ip = lookupPublicIP(service); ip != "N/A" {
			break
		}
	}
	return ip
}

// publicIPs returns the server's addresses. The first lookup waits for the answer; later
// refreshes run in the background and keep the last known address when they fail.
func (s *ServerService) publicIPs(o publicIPOptions) (ipv4, ipv6 string) {
	want4 := o.override4 == ""
	want6 := o.override6 == "" && !o.noIPv6

	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if s.ipCheckedAt.IsZero() {
		s.ipCheckedAt = time.Now()
	}
	if want4 && s.cachedIPv4 == "" {
		s.cachedIPv4 = firstPublicIP(publicIPv4Services)
	}
	if want6 && s.cachedIPv6 == "" {
		s.cachedIPv6 = firstPublicIP(publicIPv6Services)
	}
	if o.refresh > 0 && !s.ipRefreshing && time.Since(s.ipCheckedAt) >= o.refresh {
		s.ipRefreshing = true
		s.ipCheckedAt = time.Now()
		go s.refreshPublicIPs(want4, want6)
	}

	ipv4, ipv6 = s.cachedIPv4, s.cachedIPv6
	if !want4 {
		ipv4 = o.override4
	}
	if o.override6 != "" {
		ipv6 = o.override6
	} else if o.noIPv6 {
		ipv6 = "N/A"
	}
	return ipv4, ipv6
}

func (s *ServerService) refreshPublicIPs(want4, want6 bool) {
	ipv4, ipv6 := "N/A", "N/A"
	if want4 {
		ipv4 = firstPublicIP(publicIPv4Services)
	}
	if want6 {
		ipv6 = firstPublicIP(publicIPv6Services)
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if ipv4 != "N/A" {
		s.cachedIPv4 = ipv4
	}
	if ipv6 != "N/A" {
		s.cachedIPv6 = ipv6
	}
	s.ipRefreshing = false
}
