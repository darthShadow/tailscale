// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"cmp"
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/tailcfg"
)

// TestCapEndpointsPartition checks CapEndpoints against a stable sort by rank,
// cut at the limit. The lists hold 63, 64 and 65 entries. Every ordered pair of
// the endpoint classes, each type in each address family, fills a list twice:
// alternating, and with one entry of the second class after all of the first.
func TestCapEndpointsPartition(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	// A class of lower rank is kept before one of higher rank.
	classes := []struct {
		typ  tailcfg.EndpointType
		addr netip.Addr
		rank int
	}{
		{tailcfg.EndpointSTUN, v4, 0},
		{tailcfg.EndpointSTUN, v6, 0},
		{tailcfg.EndpointSTUN4LocalPort, v4, 0},
		{tailcfg.EndpointSTUN4LocalPort, v6, 0},
		{tailcfg.EndpointPortmapped, v4, 0},
		{tailcfg.EndpointPortmapped, v6, 0},
		{tailcfg.EndpointExplicitConf, v4, 0},
		{tailcfg.EndpointExplicitConf, v6, 0},
		{tailcfg.EndpointLocal, v4, 1},
		{tailcfg.EndpointLocal, v6, 2},
		{tailcfg.EndpointUnknownType, v4, 1},
		{tailcfg.EndpointUnknownType, v6, 2},
	}

	check := func(n, first, second int, shape string, classAt func(i int) int) {
		t.Helper()
		eps := make([]tailcfg.Endpoint, n)
		order := make([]int, n)
		for i := range eps {
			class := classes[classAt(i)]
			// The port tells the entries apart, so that order shows.
			eps[i] = tailcfg.Endpoint{Addr: netip.AddrPortFrom(class.addr, uint16(i+1)), Type: class.typ}
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int {
			return cmp.Compare(classes[classAt(a)].rank, classes[classAt(b)].rank)
		})
		sorted := make([]tailcfg.Endpoint, n)
		for i, from := range order {
			sorted[i] = eps[from]
		}
		before := slices.Clone(eps)
		for _, limit := range []int{-1, 0, 1, 32, 63, 64, 65, 66} {
			got := CapEndpoints(eps, limit)
			want := sorted[:max(0, min(limit, n))]
			if !slices.Equal(got, want) {
				t.Fatalf("CapEndpoints kept the wrong entries: %d entries of classes %d and %d, %s, limit %d:\n"+
					" got %v\nwant %v", n, first, second, shape, limit, got, want)
			}
			if !slices.Equal(eps, before) {
				t.Fatalf("CapEndpoints changed its input: %d entries of classes %d and %d, %s, limit %d",
					n, first, second, shape, limit)
			}
		}
	}

	for _, n := range []int{63, 64, 65} {
		for first := range classes {
			for second := range classes {
				check(n, first, second, "alternating", func(i int) int {
					if i%2 == 0 {
						return first
					}
					return second
				})
				check(n, first, second, "second class last", func(i int) int {
					if i < n-1 {
						return first
					}
					return second
				})
			}
		}
	}
}
