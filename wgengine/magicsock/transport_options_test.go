// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bufio"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/health"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
)

// These listeners implement the packet boundary entirely in memory. In
// particular, NewConn must not open UDP sockets in the pipe-based tests.
type idlePacketListener struct{}

func (idlePacketListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return &idlePacketConn{blockForeverConn: newBlockForeverConn()}, nil
}

type idlePacketConn struct{ *blockForeverConn }

func (c *idlePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromUDPAddrPort(b)
	return n, net.UDPAddrFromAddrPort(ap), err
}

func (c *idlePacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("WriteTo %T: want *net.UDPAddr", a)
	}
	return c.WriteToUDPAddrPort(b, ua.AddrPort())
}

func newPacketListenerTestConn(t *testing.T, opts Options) *Conn {
	t.Helper()
	opts.TestOnlyPacketListener = idlePacketListener{}
	return newConfiguredTestConn(t, opts)
}

func newConfiguredTestConn(t *testing.T, opts Options) *Conn {
	t.Helper()
	bus := eventbustest.NewBus(t)
	opts.EventBus = bus
	opts.NetMon = netmon.NewStatic()
	opts.Logf = t.Logf
	opts.HealthTracker = health.NewTracker(bus)
	opts.Metrics = new(usermetric.Registry)
	opts.DisablePortMapper = true
	c, err := NewConn(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	c.privateKey = key.NewNode()
	c.publicKeyAtomic.Store(c.privateKey.Public())
	c.havePrivateKey.Store(true)
	return c
}

func signalingDERPMap() *tailcfg.DERPMap {
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{
			{Name: "test", RegionID: 1, HostName: "signal.invalid", IPv4: "none", IPv6: "none"},
		}},
	}}
}

func captureDERPDataWrites(c *Conn) chan derpWriteRequest {
	c.derpMap = signalingDERPMap()
	c.derpMapAtomic.Store(c.derpMap)
	ch := make(chan derpWriteRequest, 32)
	region := func() *tailcfg.DERPRegion { return c.derpMap.Regions[1] }
	dc := derphttp.NewRegionClient(c.privateKey, c.logf, c.netMon, region)
	c.activeDerp = map[tailcfg.DERPRegionID]activeDerp{
		1: {c: dc, cancel: func() {}, writeCh: ch, lastWrite: new(time.Time)},
	}
	close(c.derpStarted)
	return ch
}

func TestRelayedDataAllowedPerPeer(t *testing.T) {
	denied, allowed := key.NewNode().Public(), key.NewNode().Public()
	for _, usePolicy := range []bool{false, true} {
		t.Run(fmt.Sprintf("policy=%t", usePolicy), func(t *testing.T) {
			var calls int
			allowDenied := false
			opts := Options{}
			if usePolicy {
				opts.RelayedDataAllowed = func(peer key.NodePublic) bool {
					calls++
					return peer != denied || allowDenied
				}
			}
			c := newPacketListenerTestConn(t, opts)
			ch := captureDERPDataWrites(c)
			derpAddr := netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
			for _, peer := range []key.NodePublic{denied, allowed} {
				for _, isDisco := range []bool{false, true} {
					want := !usePolicy || peer != denied || isDisco
					sent, err := c.sendAddr(derpAddr, peer, []byte("packet"), isDisco, false)
					if sent != want || err != nil {
						t.Fatalf("peer=%v disco=%t: sent=%t err=%v, want %t", peer, isDisco, sent, err, want)
					}
					select {
					case wr := <-ch:
						if !want || wr.pubKey != peer || wr.isDisco != isDisco {
							t.Fatalf("unexpected DERP write: %+v", wr)
						}
					default:
						if want {
							t.Fatal("DERP write missing")
						}
					}
				}
			}
			direct := netip.MustParseAddrPort("127.0.0.1:1234")
			if sent, err := c.sendAddr(direct, denied, []byte("direct"), false, false); !sent || err != nil {
				t.Fatalf("direct copy: sent=%t err=%v", sent, err)
			}
			if !usePolicy {
				if got := c.DERPDataSuppressed(); got != 0 {
					t.Fatalf("default suppressed = %d, want 0", got)
				}
				return
			}
			if calls != 2 {
				t.Fatalf("policy calls = %d, want 2", calls)
			}
			if got := c.DERPDataSuppressed(); got != 1 {
				t.Fatalf("suppressed = %d, want 1", got)
			}
			allowDenied = true
			if sent, err := c.sendAddr(derpAddr, denied, nil, false, false); !sent || err != nil {
				t.Fatalf("changed policy: sent=%t err=%v", sent, err)
			}
			if calls != 3 {
				t.Fatalf("policy calls after change = %d, want 3", calls)
			}
		})
	}
}

func TestRelayedDataSentPerPeer(t *testing.T) {
	denied, allowed := key.NewNode().Public(), key.NewNode().Public()
	for _, withCallback := range []bool{true, false} {
		t.Run(fmt.Sprintf("callback=%t", withCallback), func(t *testing.T) {
			calls := map[key.NodePublic]int{}
			opts := Options{
				RelayedDataAllowed: func(peer key.NodePublic) bool { return peer != denied },
			}
			if withCallback {
				opts.RelayedDataSent = func(peer key.NodePublic) {
					calls[peer]++
				}
			}
			c := newPacketListenerTestConn(t, opts)
			ch := captureDERPDataWrites(c)
			derpAddr := netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
			for _, peer := range []key.NodePublic{denied, allowed} {
				for _, isDisco := range []bool{false, true} {
					want := peer != denied || isDisco
					sent, err := c.sendAddr(derpAddr, peer, []byte("packet"), isDisco, false)
					if sent != want || err != nil {
						t.Fatalf("peer=%v disco=%t: sent=%t err=%v, want %t", peer, isDisco, sent, err, want)
					}
					select {
					case wr := <-ch:
						if !want || wr.pubKey != peer || wr.isDisco != isDisco {
							t.Fatalf("unexpected DERP write: %+v", wr)
						}
					default:
						if want {
							t.Fatal("DERP write missing")
						}
					}
				}
			}
			// Region 2 is not in the DERP map, so it has no writer.
			noWriter := netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 2)
			if sent, err := c.sendAddr(noWriter, allowed, []byte("packet"), false, false); sent || err != nil {
				t.Fatalf("region without writer: sent=%t err=%v, want false and nil", sent, err)
			}
			direct := netip.MustParseAddrPort("127.0.0.1:1234")
			if sent, err := c.sendAddr(direct, allowed, []byte("direct"), false, false); !sent || err != nil {
				t.Fatalf("direct copy: sent=%t err=%v", sent, err)
			}

			wantCalls := map[key.NodePublic]int{}
			if withCallback {
				wantCalls[allowed] = 1
			}
			if !maps.Equal(calls, wantCalls) {
				t.Fatalf("callback calls = %v, want %v", calls, wantCalls)
			}
		})
	}
}

func TestSignalingRegionDial(t *testing.T) {
	s := derpserver.New(key.NewNode(), t.Logf)
	defer func() { _ = s.Close() }()
	var calls atomic.Int32
	dial := func(ctx context.Context, url string) (net.Conn, error) {
		calls.Add(1)
		if url != "https://signal.invalid/derp" {
			return nil, fmt.Errorf("unexpected dial URL %q", url)
		}
		client, peer := net.Pipe()
		brw := bufio.NewReadWriter(bufio.NewReader(peer), bufio.NewWriter(peer))
		go s.Accept(t.Context(), peer, brw, "127.0.0.1:1") //nolint:contextcheck // the server side outlives the dial
		return client, nil
	}
	opts := Options{SignalingRegions: map[int]SignalingRegion{1: {Dial: dial}}}
	a, b := newPacketListenerTestConn(t, opts), newPacketListenerTestConn(t, opts)
	for _, c := range []*Conn{a, b} {
		c.SetDERPMapWithoutReSTUN(signalingDERPMap())
		if ch := c.derpWriteChanForRegion(1, key.NodePublic{}); ch == nil {
			t.Fatal("missing region")
		}
		c.mu.Lock()
		dc := c.activeDerp[1].c
		c.mu.Unlock()
		if dc.StreamDial == nil {
			t.Fatal("region did not install StreamDial")
		}
		c.WaitReady(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := dc.Ping(ctx)
		cancel()
		if err != nil {
			t.Fatalf("DERP handshake: %v", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("stream calls = %d, want 2", calls.Load())
	}
	if !s.IsClientConnectedForTest(a.privateKey.Public()) || !s.IsClientConnectedForTest(b.privateKey.Public()) {
		t.Fatal("clients not registered")
	}
	// A Ping is encrypted as a disco frame; a Pong over this same region
	// proves both directions pass through magicsock's region transport.
	var peerNode tailcfg.NodeView
	for i, pair := range [][2]*Conn{{a, b}, {b, a}} {
		c, peer := pair[0], pair[1]
		node := (&tailcfg.Node{
			ID:       tailcfg.NodeID(i + 1),
			Name:     "peer.test",
			Key:      peer.privateKey.Public(),
			DiscoKey: peer.discoAtomic.Public(),
			HomeDERP: 1,
		}).View()
		c.mu.Lock()
		c.upsertPeerLocked(node, debugFlags{}, 1)
		c.mu.Unlock()
		if c == a {
			peerNode = node
		}
		fns, _, err := c.Bind().Open(0)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			// The receive ends with an error when the bind closes below.
			_, _ = fns[len(fns)-1](make([]byte, 2048), make([]wgconn.ReceivedPacket, 1))
		}()
		t.Cleanup(func() {
			_ = c.Bind().Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("DERP receive did not close")
			}
		})
	}
	pong := make(chan *ipnstate.PingResult, 1)
	a.Ping(peerNode, new(ipnstate.PingResult), 0, func(res *ipnstate.PingResult) { pong <- res })
	select {
	case res := <-pong:
		if res.Err != "" || res.DERPRegionID != 1 {
			t.Fatalf("disco round trip = %+v, want region 1", res)
		}
	case <-time.After(time.Second):
		t.Fatal("disco frame did not round-trip through signaling region")
	}
}
