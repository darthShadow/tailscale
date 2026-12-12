// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

// Only Android gates the local network, so on any other host the tests set
// gatesLocalNetwork to run the rule.

// monitorOf returns a network monitor whose interface list is ifs.
func monitorOf(t *testing.T, ifs ...netmon.Interface) *netmon.Monitor {
	t.Helper()
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) { return ifs, nil })
	t.Cleanup(func() { netmon.RegisterInterfaceGetter(nil) })
	return netmon.NewStatic()
}

// testInterface is an interface with flags and one address, a prefix.
func testInterface(name string, flags net.Flags, prefix string) netmon.Interface {
	p := netip.MustParsePrefix(prefix)
	return netmon.Interface{
		Interface: &net.Interface{Name: name, Flags: flags},
		AltAddrs: []net.Addr{&net.IPNet{
			IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
		}},
	}
}

// denyConn is an in-memory packet conn whose writes to some addresses fail.
type denyConn struct {
	*idlePacketConn

	err func(netip.AddrPort) error
}

func (c *denyConn) WriteToUDPAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	if err := c.err(addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *denyConn) WriteTo(b []byte, a net.Addr) (int, error) {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("denyConn: unsupported address type %T", a)
	}
	return c.WriteToUDPAddrPort(b, ua.AddrPort())
}

type denyListener struct{ err func(netip.AddrPort) error }

func (d denyListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return &denyConn{idlePacketConn: &idlePacketConn{blockForeverConn: newBlockForeverConn()}, err: d.err}, nil
}

func newDenyTestConn(t *testing.T, err func(netip.AddrPort) error) *Conn {
	t.Helper()
	return newConfiguredTestConn(t, Options{TestOnlyPacketListener: denyListener{err: err}})
}

// Only the OS refusing a send to a local-network address marks the network
// denied; no other error and no other address does.
func TestLocalSendDeniedIsSetOnlyByPermissionDenialToALocalAddress(t *testing.T) {
	wrapped := &net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EPERM)}
	mon := monitorOf(t,
		testInterface("wlan0", net.FlagUp, "2001:db8:1::5/64"),
		testInterface("tun0", net.FlagUp, "2001:db8:2::5/64"),
		testInterface("eth1", 0, "2001:db8:3::5/64"),
		testInterface("vpn0", net.FlagUp|net.FlagPointToPoint, "2001:db8:4::5/64"),
	)
	for _, tc := range []struct {
		name string
		addr string
		err  error
		want bool
	}{
		{"private IPv4", "192.168.1.10", syscall.EPERM, true},
		{"wrapped EPERM", "10.0.0.7", wrapped, true},
		{"link-local IPv4", "169.254.1.1", syscall.EPERM, true},
		{"unique local IPv6", "fd00::1", syscall.EPERM, true},
		{"link-local IPv6", "fe80::1", syscall.EPERM, true},
		{"public IPv4", "203.0.113.5", syscall.EPERM, false},
		{"carrier-grade NAT range", "100.64.1.1", syscall.EPERM, true},
		{"IPv6 on a connected network", "2001:db8:1::10", syscall.EPERM, true},
		{"IPv6 off the connected networks", "2001:db8:9::10", syscall.EPERM, false},
		{"IPv6 in a VPN's prefix", "2001:db8:2::10", syscall.EPERM, false},
		{"IPv6 in a down interface's prefix", "2001:db8:3::10", syscall.EPERM, false},
		{"IPv6 in a point-to-point prefix", "2001:db8:4::10", syscall.EPERM, false},
		{"loopback", "127.0.0.1", syscall.EPERM, false},
		{"private, deadline", "192.168.1.10", os.ErrDeadlineExceeded, false},
		{"private, refused", "192.168.1.10", syscall.ECONNREFUSED, false},
		{"private, no error", "192.168.1.10", nil, false},
	} {
		c := &Conn{logf: func(string, ...any) {}, netMon: mon, gatesLocalNetwork: true}
		c.noteLocalSendDenied(c.localDenyGen(), netip.MustParseAddr(tc.addr), tc.err)
		if got := c.LocalSendDenied(); got != tc.want {
			t.Errorf("%s: LocalSendDenied = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A send that the OS refuses reaches the flag and rebinds nothing, on both send
// paths: sendUDP carries discovery and sendUDPBatch carries data.
func TestSendUDPRecordsADenialAndSkipsTheRebind(t *testing.T) {
	local := netip.MustParseAddrPort("192.168.1.10:41641")
	// Only the flag and the rebind count matter, not the errors.
	for name, send := range map[string]func(*Conn){
		"sendUDP": func(c *Conn) { _, _ = c.sendUDP(local, []byte("x"), true, false) },
		"sendUDPBatch": func(c *Conn) {
			buffs := [][]byte{make([]byte, packet.GeneveFixedHeaderLength+1)}
			_, _ = c.sendUDPBatch(0, epAddr{ap: local}, buffs, packet.GeneveFixedHeaderLength)
		},
	} {
		c := newDenyTestConn(t, func(netip.AddrPort) error { return syscall.EPERM })
		c.gatesLocalNetwork = true
		before := metricRebindCalls.Value()
		send(c)
		if !c.LocalSendDenied() {
			t.Errorf("%s: LocalSendDenied = false, want true", name)
		}
		if metricRebindCalls.Value() != before {
			t.Errorf("%s rebound after a local-network denial", name)
		}
	}
}

// A failed send is swallowed as a lost packet while netcheck says the family is
// missing (noV4, noV6). A denial to a local-network address is not swallowed,
// so the flag comes back after a clear even then; every other error, and a
// denial to any other address, stays swallowed.
func TestLocalSendDenialIsNotSwallowedByNoV4OrNoV6(t *testing.T) {
	for _, tc := range []struct {
		name       string
		addr       string
		err        error
		wantDenied bool
	}{
		{"private IPv4, denied", "192.168.1.10:41641", syscall.EPERM, true},
		{"unique local IPv6, denied", "[fd00::1]:41641", syscall.EPERM, true},
		{"public IPv4, denied", "203.0.113.5:41641", syscall.EPERM, false},
		{"public IPv6, denied", "[2001:db8::1]:41641", syscall.EPERM, false},
		{"private IPv4, refused", "192.168.1.10:41641", syscall.ECONNREFUSED, false},
		{"unique local IPv6, refused", "[fd00::1]:41641", syscall.ECONNREFUSED, false},
	} {
		c := newDenyTestConn(t, func(netip.AddrPort) error { return tc.err })
		c.gatesLocalNetwork = true
		c.noV4.Store(true)
		c.noV6.Store(true)
		_, err := c.sendUDP(netip.MustParseAddrPort(tc.addr), []byte("x"), true, false)
		if got := c.LocalSendDenied(); got != tc.wantDenied {
			t.Errorf("%s: LocalSendDenied = %v, want %v", tc.name, got, tc.wantDenied)
		}
		if got := err != nil; got != tc.wantDenied {
			t.Errorf("%s: sendUDP error = %v, want an error only for a local-network denial (%v)",
				tc.name, err, tc.wantDenied)
		}
	}
}

// A denied send to the local network does not rebind the socket, which would
// only disturb working paths; a denied send elsewhere still does.
func TestLocalSendDenialDoesNotRebind(t *testing.T) {
	for _, tc := range []struct {
		name       string
		addr       string
		wantRebind bool
	}{
		{"local network", "192.168.1.10", false},
		{"public", "203.0.113.5", true},
	} {
		c := newDenyTestConn(t, func(netip.AddrPort) error { return syscall.EPERM })
		c.gatesLocalNetwork = true
		before := metricRebindCalls.Value()
		c.maybeRebindOnSendError(c.localDenyGen(), netip.MustParseAddr(tc.addr), &net.OpError{Err: syscall.EPERM})
		if rebound := metricRebindCalls.Value() != before; rebound != tc.wantRebind {
			t.Errorf("%s: rebound = %v, want %v", tc.name, rebound, tc.wantRebind)
		}
	}
}

// Off Android an EPERM to a private address keeps its upstream meaning: the
// socket is rebound and no denial is recorded.
func TestPermissionDenialOffAndroidKeepsTheUpstreamRebind(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("Android records the denial")
	}
	c := newDenyTestConn(t, func(netip.AddrPort) error { return syscall.EPERM })
	before := metricRebindCalls.Value()
	c.maybeRebindOnSendError(c.localDenyGen(), netip.MustParseAddr("192.168.1.10"), &net.OpError{Err: syscall.EPERM})
	if metricRebindCalls.Value() == before {
		t.Error("off Android: rebound = false, want true")
	}
	if c.LocalSendDenied() {
		t.Error("off Android: LocalSendDenied = true, want false")
	}
}

// A send that was in flight when the network was cleared (the user granted the
// permission) cannot set the flag afterwards, and does not rebind; a send that
// starts after the clear can.
func TestDenialFromASendPausedAcrossAClearDoesNotLand(t *testing.T) {
	var once sync.Once
	entered, release := make(chan struct{}), make(chan struct{})
	c := newDenyTestConn(t, func(netip.AddrPort) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return syscall.EPERM
	})
	c.gatesLocalNetwork = true
	local := netip.MustParseAddrPort("192.168.1.10:41641")
	before := metricRebindCalls.Value()
	done := make(chan struct{})
	go func() {
		_, _ = c.sendUDP(local, []byte("x"), true, false) // only the flag and the rebind count matter
		close(done)
	}()
	<-entered
	c.ClearLocalSendDenied()
	close(release)
	<-done
	if c.LocalSendDenied() {
		t.Error("a denial from before the clear set the flag")
	}
	if metricRebindCalls.Value() != before {
		t.Error("a stale denial rebound the socket")
	}
	_, _ = c.sendUDP(local, []byte("x"), true, false)
	if !c.LocalSendDenied() {
		t.Error("a denial from after the clear did not set the flag")
	}
}

// While the network is denied, discovery sends no ping to a local-network
// candidate; public candidates are still pinged. A rebind or an explicit clear
// lets the next send try again.
func TestLocalSendDeniedSkipsLocalCandidatesUntilCleared(t *testing.T) {
	local := netip.MustParseAddrPort("192.168.1.10:7")
	public := netip.MustParseAddrPort("203.0.113.5:7")
	c := &Conn{logf: func(string, ...any) {}, gatesLocalNetwork: true}
	c.discoAtomic.Set(key.NewDisco())
	de := &endpoint{
		c:             c,
		sentPing:      make(map[stun.TxID]sentPing),
		endpointState: map[netip.AddrPort]*endpointState{local: {}, public: {}},
	}
	de.updateDiscoKey(key.NewDisco().Public())
	// sendDiscoPingsLocked needs de.mu, which the goroutine of each ping takes
	// when its send fails; holding it here keeps the maps race-free.
	pinged := func() (localPinged, publicPinged bool) {
		now := mono.Now()
		de.mu.Lock()
		defer de.mu.Unlock()
		de.endpointState[local].lastPing, de.endpointState[public].lastPing = 0, 0
		de.sendDiscoPingsLocked(now, false)
		return de.endpointState[local].lastPing == now, de.endpointState[public].lastPing == now
	}
	if lp, pp := pinged(); !lp || !pp {
		t.Fatalf("before a denial: local pinged = %v, public pinged = %v, want both", lp, pp)
	}
	c.noteLocalSendDenied(c.localDenyGen(), local.Addr(), syscall.EPERM)
	if lp, pp := pinged(); lp || !pp {
		t.Fatalf("while denied: local pinged = %v, public pinged = %v, want public only", lp, pp)
	}
	c.ClearLocalSendDenied()
	if lp, _ := pinged(); !lp {
		t.Fatal("after ClearLocalSendDenied the local candidate was still skipped")
	}
}

// A rebind forgets the denial: the network, or the permission, may differ now.
func TestRebindClearsLocalSendDenied(t *testing.T) {
	c := newDenyTestConn(t, func(netip.AddrPort) error { return nil })
	c.gatesLocalNetwork = true
	c.noteLocalSendDenied(c.localDenyGen(), netip.MustParseAddr("192.168.1.10"), syscall.EPERM)
	if !c.LocalSendDenied() {
		t.Fatal("the denial was not recorded")
	}
	c.Rebind()
	if c.LocalSendDenied() {
		t.Fatal("Rebind kept the denial")
	}
}
