// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"syscall"
	"testing"

	"tailscale.com/tailcfg"
)

// noV4SendAfterNetcheck runs one netcheck on a Conn whose every UDP send fails,
// against one DERP node with the given STUN port (negative disables STUN), and
// returns whether the Conn then believes IPv4 sending is broken.
func noV4SendAfterNetcheck(t *testing.T, stunPort int) bool {
	t.Helper()
	c := newDenyTestConn(t, func(netip.AddrPort) error { return syscall.ENETUNREACH })
	// A test node (STUNTestIP) is planned a probe without a network interface;
	// Avoid keeps netcheck's HTTPS fallback off the network.
	c.mu.Lock()
	c.derpMap = &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Avoid: true, Nodes: []*tailcfg.DERPNode{
			{
				Name: "1a", RegionID: 1, HostName: "derp.invalid", IPv6: "none",
				STUNTestIP: "127.0.0.1", STUNPort: stunPort,
			},
		}},
	}}
	c.mu.Unlock()
	if _, err := c.updateNetInfo(t.Context()); err != nil {
		t.Fatalf("updateNetInfo: %v", err)
	}
	return c.noV4Send.Load()
}

// A netcheck that sent no IPv4 probe says nothing about the socket, so it must
// not mark IPv4 sending as broken: the next endpoint update would rebind, about
// once a minute for an engine that disables STUN.
func TestNoV4SendIsNotSetWhenNoProbeWasSent(t *testing.T) {
	t.Parallel()
	if noV4SendAfterNetcheck(t, -1) {
		t.Error("noV4Send = true after a netcheck with STUN disabled, want false")
	}
}

// A netcheck that sent a probe and had the send fail still marks IPv4 sending
// as broken, so the next endpoint update rebinds as upstream does.
func TestNoV4SendIsSetByAFailedProbe(t *testing.T) {
	t.Parallel()
	if !noV4SendAfterNetcheck(t, 0) {
		t.Error("noV4Send = false after a refused probe, want true")
	}
}
