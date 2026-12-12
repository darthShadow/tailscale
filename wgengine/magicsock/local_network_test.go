// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"

	"tailscale.com/net/stun"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

// Only Android reports a local-network denial, so on any other host the tests
// install the Android rule on the Conn (permissionDeniedFn). The production
// rule is isPermissionDenied, in the build-tagged files; the tests that do not
// install a rule run it as it is.
func androidRule(err error) bool { return errors.Is(err, syscall.EPERM) }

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
		{"carrier-grade NAT range", "100.64.1.1", syscall.EPERM, false},
		{"loopback", "127.0.0.1", syscall.EPERM, false},
		{"private, deadline", "192.168.1.10", os.ErrDeadlineExceeded, false},
		{"private, refused", "192.168.1.10", syscall.ECONNREFUSED, false},
		{"private, no error", "192.168.1.10", nil, false},
	} {
		c := &Conn{logf: func(string, ...any) {}, permissionDeniedFn: androidRule}
		c.noteLocalSendDenied(c.localDenyGen(), netip.MustParseAddr(tc.addr), tc.err)
		if got := c.LocalSendDenied(); got != tc.want {
			t.Errorf("%s: LocalSendDenied = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A send that fails with a denial reaches the flag through sendUDP, the path
// every direct send takes. The test stands EACCES in for EPERM, which Linux
// swallows as a lost packet before sendUDP sees it; the Conn's rule says that
// EACCES is the denial.
func TestSendUDPRecordsADenialAndSkipsTheRebind(t *testing.T) {
	c := newDenyTestConn(t, func(netip.AddrPort) error { return syscall.EACCES })
	c.permissionDeniedFn = func(err error) bool { return errors.Is(err, syscall.EACCES) }
	before := metricRebindCalls.Value()
	// The returned error is TestLocalSendDenialIsNotSwallowedByNoV4OrNoV6's subject.
	_, _ = c.sendUDP(netip.MustParseAddrPort("192.168.1.10:41641"), []byte("x"), true, false)
	if !c.LocalSendDenied() {
		t.Error("sendUDP: LocalSendDenied = false, want true")
	}
	if metricRebindCalls.Value() != before {
		t.Error("sendUDP rebound after a local-network denial")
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
		{"private IPv4, denied", "192.168.1.10:41641", syscall.EACCES, true},
		{"unique local IPv6, denied", "[fd00::1]:41641", syscall.EACCES, true},
		{"public IPv4, denied", "203.0.113.5:41641", syscall.EACCES, false},
		{"public IPv6, denied", "[2001:db8::1]:41641", syscall.EACCES, false},
		{"private IPv4, refused", "192.168.1.10:41641", syscall.ECONNREFUSED, false},
		{"unique local IPv6, refused", "[fd00::1]:41641", syscall.ECONNREFUSED, false},
	} {
		c := newDenyTestConn(t, func(netip.AddrPort) error { return tc.err })
		c.permissionDeniedFn = func(err error) bool { return errors.Is(err, syscall.EACCES) }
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
		c.permissionDeniedFn = androidRule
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
		return syscall.EACCES
	})
	c.permissionDeniedFn = func(err error) bool { return errors.Is(err, syscall.EACCES) }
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
	c := &Conn{logf: func(string, ...any) {}, permissionDeniedFn: androidRule}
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
	c.permissionDeniedFn = androidRule
	c.noteLocalSendDenied(c.localDenyGen(), netip.MustParseAddr("192.168.1.10"), syscall.EPERM)
	if !c.LocalSendDenied() {
		t.Fatal("the denial was not recorded")
	}
	c.Rebind()
	if c.LocalSendDenied() {
		t.Fatal("Rebind kept the denial")
	}
}
