// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"net"

	"tailscale.com/tailcfg"
)

// SignalingRegion supplies a transport for a region's DERP stream.
type SignalingRegion struct {
	// Dial returns a stream that speaks DERP from its first byte. It owns
	// transport authentication and any HTTP upgrade and must honor ctx.
	// An error fails this attempt; magicsock's normal reconnect backoff applies.
	// The stream's Close must not wait for the peer; see
	// [derphttp.Client.StreamDial] for all that it must do.
	Dial func(ctx context.Context, url string) (net.Conn, error)
}

// DERPDataSuppressed counts non-disco DERP copies refused by RelayedDataAllowed.
func (c *Conn) DERPDataSuppressed() int64 { return c.derpDataSuppressed.Load() }

// SupportsDF reports whether the socket creation callback requires DF,
// including on replacement sockets after a rebind.
func (c *Conn) SupportsDF() bool { return c.quicDontFragment != nil }

// CapEndpoints selects at most limit endpoints, with STUN, STUN local-port,
// port-mapped and explicitly configured addresses first, then IPv4, then IPv6.
// Order within each group is stable. It does not mutate eps. A non-positive
// limit returns no endpoints.
//
// Priority follows each entry's type. An explicitly configured address that
// equals an earlier [tailcfg.EndpointLocal] entry is listed once, as that local
// entry, and keeps the lower priority.
func CapEndpoints(eps []tailcfg.Endpoint, limit int) []tailcfg.Endpoint {
	if limit <= 0 {
		return nil
	}
	selected := make([]tailcfg.Endpoint, 0, min(limit, len(eps)))
	for group := range 3 {
		for _, entry := range eps {
			priority := 2
			switch entry.Type {
			case tailcfg.EndpointSTUN, tailcfg.EndpointSTUN4LocalPort,
				tailcfg.EndpointPortmapped, tailcfg.EndpointExplicitConf:
				priority = 0
			default:
				if entry.Addr.Addr().Is4() {
					priority = 1
				}
			}
			if priority == group {
				selected = append(selected, entry)
				if len(selected) == limit {
					return selected
				}
			}
		}
	}
	return selected
}
