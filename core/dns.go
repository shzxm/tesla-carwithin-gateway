package main

import (
	"context"
	"log"
	"net"
	"strings"
	"time"
)

var defaultFallbackDNS = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"1.1.1.1:53",
	"8.8.8.8:53",
}

func normalizeDNSServers(configured []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(configured)+len(defaultFallbackDNS))

	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		// Strip IPv6 zone identifier if present (e.g. fe80::1%wlan0)
		if idx := strings.IndexByte(s, '%'); idx != -1 {
			s = s[:idx]
		}
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			host = strings.Trim(s, "[]")
			port = "53"
		}
		ip := net.ParseIP(host)
		if ip != nil && ip.IsLoopback() {
			// Skip loopback DNS (e.g. 127.0.0.1 / ::1) to avoid Android [::1]:53 connection refused.
			return
		}
		addr := net.JoinHostPort(host, port)
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}

	for _, s := range configured {
		add(s)
	}
	for _, s := range defaultFallbackDNS {
		add(s)
	}
	return out
}

// initDNSResolver configures Go's default pure-Go resolver for Android where /etc/resolv.conf
// is absent and Go otherwise falls back to [::1]:53 (connection refused).
func initDNSResolver(configured []string) {
	servers := normalizeDNSServers(configured)
	if len(servers) == 0 {
		return
	}
	log.Printf("[dns] configured resolver servers: %s", strings.Join(servers, ", "))
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, srv := range servers {
				conn, err := dialer.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}
