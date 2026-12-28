// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/disco"
	"tailscale.com/health"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
	"tailscale.com/types/views"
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
	return newListenerTestConn(t, opts, idlePacketListener{})
}

func newListenerTestConn(t *testing.T, opts Options, listener nettype.PacketListener) *Conn {
	t.Helper()
	opts.TestOnlyPacketListener = listener
	return newConfiguredTestConn(t, opts)
}

// failableListener is an idlePacketListener whose binds fail while refuse is set.
type failableListener struct{ refuse atomic.Bool }

func (f *failableListener) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	if f.refuse.Load() {
		return nil, errors.New("bind refused")
	}
	return idlePacketListener{}.ListenPacket(ctx, network, addr)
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
		1: {c: dc, cancel: func() {}, writeCh: ch, discoCh: ch, lastWrite: new(time.Time)},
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

// countingPacketListener hands out in-memory UDP sockets that count the writes
// of one payload to one destination.
type countingPacketListener struct {
	dst     netip.AddrPort
	payload []byte
	writes  atomic.Int64
}

func (ln *countingPacketListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return &countingPacketConn{idlePacketConn: &idlePacketConn{blockForeverConn: newBlockForeverConn()}, ln: ln}, nil
}

type countingPacketConn struct {
	*idlePacketConn

	ln *countingPacketListener
}

func (c *countingPacketConn) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	if a == c.ln.dst && bytes.Equal(b, c.ln.payload) {
		c.ln.writes.Add(1)
	}
	return len(b), nil
}

func (c *countingPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("countingPacketConn: unsupported address type %T", a)
	}
	return c.WriteToUDPAddrPort(b, ua.AddrPort())
}

// quicShortHeaderPacket returns a QUIC short-header packet as quic-go sends
// it: the fixed bit 0x40 is set in byte 0, and byte 3, a connection ID byte,
// is 0x80, the bit [device.PacketIsRetry] reads.
func quicShortHeaderPacket() []byte {
	b := make([]byte, 48)
	b[0] = 0x45
	b[3] = 0x80
	return b
}

// wireGuardHandshakePacket returns a handshake message whose little-endian
// first word is word: the message type, with wireGuardRetryBit for a retry.
func wireGuardHandshakePacket(word uint32) []byte {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint32(b, word)
	return b
}

// batchOf returns one send buffer per payload, each behind the Geneve header
// space that [Conn.SendTo] expects.
func batchOf(payloads ...[]byte) [][]byte {
	buffs := make([][]byte, len(payloads))
	for i, p := range payloads {
		buffs[i] = append(make([]byte, packet.GeneveFixedHeaderLength), p...)
	}
	return buffs
}

func TestForcedMirrorIgnoresQUICPackets(t *testing.T) {
	quic := quicShortHeaderPacket()
	udp := &countingPacketListener{dst: netip.MustParseAddrPort("192.0.2.5:41641"), payload: quic}
	peer := key.NewNode().Public()
	c := newConfiguredTestConn(t, Options{
		TestOnlyPacketListener: udp,
		RelayedDataAllowed:     func(key.NodePublic) bool { return false },
	})
	captureDERPDataWrites(c)
	node := (&tailcfg.Node{ID: 1, Key: peer, DiscoKey: key.NewDisco().Public(), HomeDERP: 1}).View()
	c.mu.Lock()
	c.upsertPeerLocked(node, debugFlags{}, 1)
	de, ok := c.peerMap.endpointForNodeKey(peer)
	c.mu.Unlock()
	if !ok {
		t.Fatal("missing peer")
	}
	// A trusted direct UDP path, and a DERP home to mirror to.
	de.mu.Lock()
	de.bestAddr = addrQuality{ap: udp.dst}
	de.trustBestAddrUntil = mono.Now().Add(time.Hour)
	de.mu.Unlock()

	if err := c.SendTo(0, batchOf(quic), de, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("SendTo: %v", err)
	}
	if got := udp.writes.Load(); got != 1 {
		t.Errorf("UDP copies = %d, want 1", got)
	}
	if got := c.DERPDataSuppressed(); got != 0 {
		t.Errorf("DERPDataSuppressed = %d, want 0", got)
	}
}

func TestHandshakeRetryDetection(t *testing.T) {
	const (
		initiation = device.MessageInitiationType
		response   = device.MessageResponseType
	)
	quic := quicShortHeaderPacket()
	for _, tc := range []struct {
		name  string
		buffs [][]byte
		want  bool
	}{
		{"initiation with retry bit", batchOf(wireGuardHandshakePacket(initiation | wireGuardRetryBit)), true},
		{"response with retry bit", batchOf(wireGuardHandshakePacket(response | wireGuardRetryBit)), true},
		{"initiation without retry bit", batchOf(wireGuardHandshakePacket(initiation)), false},
		{"response without retry bit", batchOf(wireGuardHandshakePacket(response)), false},
		{"QUIC short header with byte 3 0x80", batchOf(quic), false},
		{"QUIC and initiation retry", batchOf(quic, wireGuardHandshakePacket(initiation|wireGuardRetryBit)), true},
	} {
		got := batchContainsHandshakeRetry(tc.buffs, packet.GeneveFixedHeaderLength)
		if got != tc.want {
			t.Errorf("%s: batchContainsHandshakeRetry = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func orderedTestEndpoints(n int) []tailcfg.Endpoint {
	eps := make([]tailcfg.Endpoint, n)
	for i := range eps {
		addr := netip.MustParseAddr("2001:db8::1")
		typ := tailcfg.EndpointLocal
		switch i % 4 {
		case 1:
			addr = netip.MustParseAddr("192.0.2.1")
		case 2:
			typ = tailcfg.EndpointSTUN
		case 3:
			typ = tailcfg.EndpointPortmapped
		default: // 0 keeps the IPv6 local endpoint
		}
		eps[i] = tailcfg.Endpoint{Addr: netip.AddrPortFrom(addr, uint16(i+1)), Type: typ}
	}
	return eps
}

func TestCapEndpointsOrder(t *testing.T) {
	eps := orderedTestEndpoints(8)
	stun4 := tailcfg.Endpoint{Addr: netip.MustParseAddrPort("192.0.2.2:9"), Type: tailcfg.EndpointSTUN4LocalPort}
	eps = append(eps, stun4)
	want := []tailcfg.Endpoint{eps[2], eps[3], eps[6], eps[7], eps[8], eps[1], eps[5], eps[0], eps[4]}
	before := slices.Clone(eps)
	for _, limit := range []int{0, 1, 6, 9, 64} {
		got := CapEndpoints(eps, limit)
		expect := want[:min(limit, len(want))]
		if !slices.Equal(got, expect) {
			t.Errorf("limit=%d: got %v, want %v", limit, got, expect)
		}
	}
	if !slices.Equal(eps, before) {
		t.Fatal("CapEndpoints mutates input")
	}
}

func TestCapEndpointsKeepsExplicitConfFirst(t *testing.T) {
	var eps []tailcfg.Endpoint
	for i := 1; i <= 70; i++ {
		addr := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))
		eps = append(eps, tailcfg.Endpoint{Addr: addr, Type: tailcfg.EndpointLocal})
	}
	stun := tailcfg.Endpoint{Addr: netip.MustParseAddrPort("203.0.113.5:41641"), Type: tailcfg.EndpointSTUN}
	explicitAddr := netip.MustParseAddrPort("[2001:db8::7]:50000")
	explicit := tailcfg.Endpoint{Addr: explicitAddr, Type: tailcfg.EndpointExplicitConf}
	local := slices.Clone(eps[:62])
	eps = append(eps, stun, explicit)
	want := append([]tailcfg.Endpoint{stun, explicit}, local...)
	got := CapEndpoints(eps, 64)
	if len(got) != len(want) {
		t.Fatalf("got %d endpoints, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("endpoint %d = %v, want %v", i, got[i].Addr, want[i].Addr)
		}
	}
}

func TestStaticEndpointsDuringEndpointRefresh(t *testing.T) {
	c := newTestConn(t)
	first := netip.MustParseAddrPort("198.51.100.4:51820")
	second := netip.MustParseAddrPort("203.0.113.7:50000")
	sets := []views.Slice[netip.AddrPort]{
		views.SliceOf([]netip.AddrPort{first}),
		views.SliceOf([]netip.AddrPort{first, second}),
	}
	const rounds = 200
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range rounds {
			eps, err := c.determineEndpoints(context.Background())
			if err != nil {
				t.Errorf("determineEndpoints: %v", err)
				return
			}
			for _, ep := range eps {
				if ep.Type == tailcfg.EndpointExplicitConf && ep.Addr != first && ep.Addr != second {
					t.Errorf("unexpected explicit endpoint %v", ep.Addr)
					return
				}
			}
		}
	}()
	// Keep replacing the set until the refresh loop ends, and at least rounds
	// times: a writer that finishes first leaves every later read ordered
	// after it by the connection lock, and the race goes unseen.
	for i := 0; ; i++ {
		select {
		case <-done:
			if i >= rounds {
				return
			}
		default:
		}
		c.SetStaticEndpoints(sets[i%2])
	}
}

func TestCallMeMaybeEndpointCap(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		cap, count, want, size int
	}{
		{"default", 0, 80, 80, 1520}, {"capped", 64, 80, 64, 1232}, {"short", 64, 40, 40, 800},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newPacketListenerTestConn(t, Options{MaxCallMeMaybeEndpoints: tc.cap})
			ch := captureDERPDataWrites(c)
			peerDisco := key.NewDisco()
			node := (&tailcfg.Node{
				ID: 1, Key: key.NewNode().Public(), DiscoKey: peerDisco.Public(), HomeDERP: 1,
			}).View()
			c.mu.Lock()
			c.upsertPeerLocked(node, debugFlags{}, 1)
			de, ok := c.peerMap.endpointForNodeKey(node.Key())
			c.mu.Unlock()
			if !ok {
				t.Fatal("missing peer")
			}
			c.lastEndpoints = orderedTestEndpoints(tc.count)
			c.lastEndpointsTime = time.Now()
			c.enqueueCallMeMaybe(netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1), de)
			select {
			case wr := <-ch:
				if len(wr.b) != tc.size {
					t.Fatalf("body = %d bytes, want %d", len(wr.b), tc.size)
				}
				shared := peerDisco.Shared(c.discoAtomic.Public())
				plain, ok := shared.Open(wr.b[len(disco.Magic)+32:])
				if !ok {
					t.Fatal("cannot open CallMeMaybe")
				}
				m, err := disco.Parse(plain)
				if err != nil {
					t.Fatal(err)
				}
				cmm, ok := m.(*disco.CallMeMaybe)
				if !ok {
					t.Fatalf("message = %T, want CallMeMaybe", m)
				}
				if len(cmm.MyNumber) != tc.want {
					t.Fatalf("endpoints = %d, want %d", len(cmm.MyNumber), tc.want)
				}
				wantEndpoints := c.lastEndpoints
				if tc.cap > 0 {
					wantEndpoints = CapEndpoints(c.lastEndpoints, tc.cap)
				}
				for i, ep := range wantEndpoints {
					if cmm.MyNumber[i] != ep.Addr {
						t.Fatalf("endpoint %d = %v, want %v", i, cmm.MyNumber[i], ep.Addr)
					}
				}
			case <-time.After(time.Second):
				t.Fatal("CallMeMaybe not sent")
			}
		})
	}
}

// A relay writer that has fallen behind drops no discovery message, whether
// other discovery messages or data packets are queued behind it, and it still
// writes the data.
func TestStalledRelayWriterKeepsDiscovery(t *testing.T) {
	const discos = 2 * derpWriteQueueDepth
	const discoMark, dataMark = 1, 2
	t.Setenv("TS_DEBUG_DERP_PER_CLIENT_SEND_QUEUE_DEPTH", "256") // the server drops none
	s := derpserver.New(key.NewNode(), t.Logf)
	t.Cleanup(func() { _ = s.Close() })
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		client, peer := net.Pipe()
		brw := bufio.NewReadWriter(bufio.NewReader(peer), bufio.NewWriter(peer))
		go s.Accept(t.Context(), peer, brw, "127.0.0.1:1") //nolint:contextcheck // the server side outlives the dial
		return client, nil
	}
	c := newConfiguredTestConn(t, Options{
		TestOnlyPacketListener: idlePacketListener{},
		SignalingRegions:       map[int]SignalingRegion{1: {Dial: dial}},
	})

	rxKey := key.NewNode()
	rx := derphttp.NewRegionClient(rxKey, t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion {
		return signalingDERPMap().Regions[1]
	})
	rx.StreamDial = dial
	t.Cleanup(func() { _ = rx.Close() })
	if _, err := rx.Recv(); err != nil { // the server now knows the receiver
		t.Fatal(err)
	}

	// The writer starts once the region's previous connection has closed.
	previous := syncs.NewWaitGroupChan()
	previous.Add(1)
	c.mu.Lock()
	c.derpMap = signalingDERPMap()
	c.derpMapAtomic.Store(c.derpMap)
	c.activeDerp = map[tailcfg.DERPRegionID]activeDerp{}
	c.prevDerp = map[tailcfg.DERPRegionID]*syncs.WaitGroupChan{1: previous}
	close(c.derpStarted)
	c.mu.Unlock()

	relay := netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
	for _, mark := range []byte{discoMark, dataMark} {
		for range discos {
			sent, err := c.sendAddr(relay, rxKey.Public(), []byte{mark}, mark == discoMark, false)
			if !sent || err != nil {
				t.Fatalf("sendAddr: sent=%t err=%v", sent, err)
			}
		}
	}
	previous.Decr()

	got := map[byte]int{}
	giveUp := time.AfterFunc(10*time.Second, func() { _ = rx.Close() })
	defer giveUp.Stop()
	for got[discoMark] < discos || got[dataMark] < derpWriteQueueDepth {
		m, err := rx.Recv()
		if err != nil {
			break
		}
		if pkt, ok := m.(derp.ReceivedPacket); ok {
			got[pkt.Data[0]]++
		}
	}
	if got[discoMark] != discos {
		t.Errorf("delivered %d of %d discovery messages", got[discoMark], discos)
	}
	if got[dataMark] != derpWriteQueueDepth {
		t.Errorf("delivered %d data packets, want the %d that their queue holds", got[dataMark], derpWriteQueueDepth)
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
		if ch := c.derpWriteChanForRegion(1, key.NodePublic{}, false); ch == nil {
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
