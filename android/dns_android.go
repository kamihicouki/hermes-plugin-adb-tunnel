// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

//go:build android

package main

import (
	"context"
	"net"
	"strings"
	"time"
)

// On Android, /etc/resolv.conf does not exist, so Go's pure-Go resolver (CGO_ENABLED=0)
// falls back to [::1]:53 and fails. Override net.DefaultResolver to query Android's
// active net.dns1/net.dns2 properties with public DNS fallback (1.1.1.1 / 8.8.8.8).
func init() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			servers := androidDNSServers()
			var lastErr error
			for _, srv := range servers {
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return d.DialContext(ctx, network, "1.1.1.1:53")
		},
	}
}

func androidDNSServers() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || net.ParseIP(ip) == nil {
			return
		}
		hp := net.JoinHostPort(ip, "53")
		if _, ok := seen[hp]; !ok {
			seen[hp] = struct{}{}
			out = append(out, hp)
		}
	}
	for _, prop := range []string{"net.dns1", "net.dns2", "net.dns3", "net.dns4"} {
		add(getPropSafe(prop, ""))
	}
	add("1.1.1.1")
	add("8.8.8.8")
	return out
}
