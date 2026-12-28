// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/nettype"
)

// TestLocalEndpointAddrPortsPartition checks localEndpointAddrPorts on every
// list of up to three addresses of the classes below, with each family's port
// absent, shared with the other family or its own.
func TestLocalEndpointAddrPortsPartition(t *testing.T) {
	classes := []struct {
		ip     netip.Addr
		family int // 4, 6, or 0 for no address
		listed netip.Addr
	}{
		{netip.MustParseAddr("192.168.1.5"), 4, netip.MustParseAddr("192.168.1.5")},
		{netip.MustParseAddr("::ffff:192.168.1.6"), 4, netip.MustParseAddr("192.168.1.6")},
		{netip.MustParseAddr("2001:db8::5"), 6, netip.MustParseAddr("2001:db8::5")},
		{netip.MustParseAddr("fe80::5%en0"), 6, netip.MustParseAddr("fe80::5%en0")},
		{ip: netip.Addr{}},
	}
	var lists [][]int
	var extend func(list []int)
	extend = func(list []int) {
		lists = append(lists, slices.Clone(list))
		if len(list) == 3 {
			return
		}
		for class := range classes {
			extend(append(list, class))
		}
	}
	extend(nil)
	// Shortest first, so that a failure names the smallest list.
	slices.SortStableFunc(lists, func(a, b []int) int { return len(a) - len(b) })

	for _, port4 := range []uint16{0, 58766} {
		for _, port6 := range []uint16{0, 58766, 63859} {
			for _, list := range lists {
				var ips []netip.Addr
				var want []netip.AddrPort
				for _, i := range list {
					class := classes[i]
					ips = append(ips, class.ip)
					switch {
					case class.family == 4 && port4 != 0:
						want = append(want, netip.AddrPortFrom(class.listed, port4))
					case class.family == 6 && port6 != 0:
						want = append(want, netip.AddrPortFrom(class.listed, port6))
					default:
					}
				}
				if got := localEndpointAddrPorts(ips, port4, port6); !slices.Equal(got, want) {
					t.Fatalf("localEndpointAddrPorts(%v, %d, %d) = %v, want %v", ips, port4, port6, got, want)
				}
			}
		}
	}
}

// TestDetermineEndpointsSocketPairPartition checks the local endpoints for every
// pair of IPv4 and IPv6 socket states, with the two ports equal or not, on hosts
// with routable and loopback addresses, loopback addresses only, and none.
func TestDetermineEndpointsSocketPairPartition(t *testing.T) {
	if !hasUDPTransport {
		t.Skip("UDP transport disabled")
	}
	ipnet := func(cidr string) *net.IPNet {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	routable := netmon.Interface{
		Interface: &net.Interface{Index: 1, MTU: 1500, Name: "en0", Flags: net.FlagUp | net.FlagBroadcast},
		AltAddrs:  []net.Addr{ipnet("192.168.1.5/24"), ipnet("2001:db8::5/64")},
	}
	loopback := netmon.Interface{
		Interface: &net.Interface{Index: 2, MTU: 65536, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback},
		AltAddrs:  []net.Addr{ipnet("127.0.0.1/8"), ipnet("::1/128")},
	}
	hosts := []struct {
		name   string
		ifaces []netmon.Interface
		v4, v6 []string // the addresses a wildcard socket is reached at
	}{
		{
			"routable and loopback",
			[]netmon.Interface{routable, loopback},
			[]string{"192.168.1.5"},
			[]string{"2001:db8::5"},
		},
		{"loopback only", []netmon.Interface{loopback}, []string{"127.0.0.1"}, []string{"::1"}},
		{"no interface", nil, nil, nil},
	}

	type state struct {
		name                     string
		bound, wildcard, closing bool
	}
	states := []state{
		{name: "wildcard", bound: true, wildcard: true},
		{name: "specific", bound: true},
		{name: "closed wildcard", bound: true, wildcard: true, closing: true},
		{name: "closed specific", bound: true, closing: true},
		{name: "no socket"},
	}
	const port4 = 58766
	specific4 := net.IPv4(192, 0, 2, 7)
	specific6 := net.ParseIP("2001:db8::7")

	var ifaces []netmon.Interface
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) { return ifaces, nil })
	t.Cleanup(func() { netmon.RegisterInterfaceGetter(nil) })

	bind := func(ruc *RebindingUDPConn, network string, s state, wildcard, specific net.IP, port int) {
		ruc.mu.Lock()
		if !s.bound {
			ruc.setConnLocked(nil, 1, "", nil)
		} else {
			ip := specific
			if s.wildcard {
				ip = wildcard
			}
			pc := &fakeLocalAddrConn{
				blockForeverConn: newBlockForeverConn(),
				addr:             &net.UDPAddr{IP: ip, Port: port},
			}
			ruc.setConnLocked([]nettype.PacketConn{pc}, 1, network, nil)
		}
		ruc.mu.Unlock()
		if s.closing {
			if err := ruc.Close(); err != nil {
				t.Fatalf("closing the %s socket: %v", network, err)
			}
		}
	}

	for _, s4 := range states {
		for _, s6 := range states {
			for _, port6 := range []int{port4, 63859} {
				for _, host := range hosts {
					ifaces = host.ifaces
					var want []tailcfg.Endpoint
					local := func(ip string, port int) {
						want = append(want, tailcfg.Endpoint{
							Addr: netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(port)),
							Type: tailcfg.EndpointLocal,
						})
					}
					if s4.wildcard && !s4.closing {
						for _, ip := range host.v4 {
							local(ip, port4)
						}
					}
					if s6.wildcard && !s6.closing {
						for _, ip := range host.v6 {
							local(ip, port6)
						}
					}
					// An IPv4 socket bound to one address is listed at that
					// address. An IPv6 one is not listed.
					if s4.bound && !s4.wildcard && !s4.closing {
						local(specific4.String(), port4)
					}

					c := newConn(t.Logf)
					c.cloudInfo = nil
					bind(&c.pconn4, "udp4", s4, net.IPv4zero, specific4, port4)
					bind(&c.pconn6, "udp6", s6, net.IPv6unspecified, specific6, port6)
					got, err := c.determineEndpoints(t.Context())
					if err != nil {
						t.Fatalf("determineEndpoints: %v", err)
					}
					if !slices.Equal(got, want) {
						t.Fatalf("determineEndpoints with IPv4 %s, IPv6 %s, IPv6 port %d, %s:\n got %v\nwant %v",
							s4.name, s6.name, port6, host.name, got, want)
					}
				}
			}
		}
	}
}
