// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	wgconn "github.com/tailscale/wireguard-go/conn"

	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

// The tests reach the new methods through interfaces, so that this package
// builds, and the tests fail, on a tree that lacks them.
type (
	trainSender interface {
		SendSegments(b []byte, size int, ep wgconn.Endpoint) error
	}
	trainSocket interface {
		WriteSegmentsTo(flow int, b []byte, size int, addr epAddr) (bool, error)
	}
)

func sendSegments(t *testing.T, c *Conn, b []byte, size int, ep wgconn.Endpoint) error {
	t.Helper()
	s, ok := any(c).(trainSender)
	if !ok {
		t.Fatal("magicsock.Conn has no SendSegments")
	}
	if err := s.SendSegments(b, size, ep); err != nil {
		return fmt.Errorf("SendSegments: %w", err)
	}
	return nil
}

// writeSegmentsTo writes on flow 0.
func writeSegmentsTo(t *testing.T, r *RebindingUDPConn, b []byte, size int, addr epAddr) (bool, error) {
	t.Helper()
	s, ok := any(r).(trainSocket)
	if !ok {
		t.Fatal("RebindingUDPConn has no WriteSegmentsTo")
	}
	sent, err := s.WriteSegmentsTo(0, b, size, addr)
	if err != nil {
		return sent, fmt.Errorf("WriteSegmentsTo: %w", err)
	}
	return sent, nil
}

type recordedTrain struct {
	b    []byte
	size int
	addr netip.AddrPort
}

// segmentRecorder is a UDP socket that records what magicsock writes to it.
// It has a WriteSegmentsTo method (the shape of batching.SegmentWriter) but is
// no batching.Conn, so datagrams that do not leave as a train arrive one by
// one, as on a socket without batching.
type segmentRecorder struct {
	*idlePacketConn

	network string

	mu        sync.Mutex
	refuse    bool  // WriteSegmentsTo declines every train
	trainErr  error // WriteSegmentsTo returns it with each train it records
	trains    []recordedTrain
	datagrams [][]byte
}

func (r *segmentRecorder) WriteSegmentsTo(b []byte, size int, addr netip.AddrPort) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuse {
		return false, nil
	}
	r.trains = append(r.trains, recordedTrain{bytes.Clone(b), size, addr})
	return true, r.trainErr
}

func (r *segmentRecorder) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.datagrams = append(r.datagrams, bytes.Clone(b))
	return len(b), nil
}

type segmentListener struct {
	mu    sync.Mutex
	conns []*segmentRecorder
}

func (ln *segmentListener) ListenPacket(_ context.Context, network, _ string) (net.PacketConn, error) {
	idle := &idlePacketConn{blockForeverConn: newBlockForeverConn()}
	r := &segmentRecorder{idlePacketConn: idle, network: network}
	ln.mu.Lock()
	defer ln.mu.Unlock()
	ln.conns = append(ln.conns, r)
	return r, nil
}

// socket returns the most recent socket magicsock opened for network.
func (ln *segmentListener) socket(t *testing.T, network string) *segmentRecorder {
	t.Helper()
	ln.mu.Lock()
	defer ln.mu.Unlock()
	for _, r := range slices.Backward(ln.conns) {
		if r.network == network {
			return r
		}
	}
	t.Fatalf("magicsock opened no %s socket", network)
	return nil
}

var segmentsDirectAddr = netip.MustParseAddrPort("192.0.2.1:1234")

// segmentsTestEndpoint returns a Conn on a recording socket and one peer with a
// trusted direct path to segmentsDirectAddr.
func segmentsTestEndpoint(t *testing.T) (*Conn, *endpoint, *segmentRecorder) {
	t.Helper()
	ln := new(segmentListener)
	c := newConfiguredTestConn(t, Options{TestOnlyPacketListener: ln})
	de := segmentsPeer(t, c, segmentsDirectAddr)
	synctest.Wait()
	return c, de, ln.socket(t, "udp4")
}

// segmentsPeer adds to c one peer with a trusted direct path to addr.
func segmentsPeer(t *testing.T, c *Conn, addr netip.AddrPort) *endpoint {
	t.Helper()
	c.mu.Lock()
	node := (&tailcfg.Node{ID: 1, Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public(), HomeDERP: 1}).View()
	c.upsertPeerLocked(node, debugFlags{}, 1)
	de, ok := c.peerMap.endpointForNodeKey(node.Key())
	c.mu.Unlock()
	if !ok {
		t.Fatal("missing peer")
	}
	now := mono.Now()
	de.mu.Lock()
	de.bestAddr = addrQuality{ap: addr}
	de.bestAddrAt = now
	de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
	de.mu.Unlock()
	return de
}

// segmentsTrain is three datagrams of a 1200-byte segment size with a shorter
// last one, each filled with its own byte so a mix-up shows.
func segmentsTrain() (b []byte, size int, want [][]byte) {
	size = 1200
	for i, n := range []int{size, size, 500} {
		seg := bytes.Repeat([]byte{byte('a' + i)}, n)
		want = append(want, seg)
		b = append(b, seg...)
	}
	return b, size, want
}

// Shunpike finds SendSegments by asserting it on the conn.Bind that Conn.Bind returns.
func TestBindIsATrainSender(t *testing.T) {
	c := newPacketListenerTestConn(t, Options{})
	if _, ok := c.Bind().(trainSender); !ok {
		t.Fatalf("%T, the Bind magicsock returns, has no SendSegments", c.Bind())
	}
}

func TestSendSegmentsDirectUDPIsOneTrain(t *testing.T) {
	for _, tc := range []struct {
		network string
		addr    netip.AddrPort
		counted func(*Conn) (packets, bytes int64)
	}{
		{"udp4", segmentsDirectAddr, func(c *Conn) (int64, int64) {
			return c.metrics.outboundPacketsIPv4Total.Value(), c.metrics.outboundBytesIPv4Total.Value()
		}},
		{"udp6", netip.MustParseAddrPort("[2001:db8::1]:1234"), func(c *Conn) (int64, int64) {
			return c.metrics.outboundPacketsIPv6Total.Value(), c.metrics.outboundBytesIPv6Total.Value()
		}},
	} {
		t.Run(tc.network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				ln := new(segmentListener)
				c := newConfiguredTestConn(t, Options{TestOnlyPacketListener: ln})
				de := segmentsPeer(t, c, tc.addr)
				synctest.Wait()
				sock := ln.socket(t, tc.network)
				b, size, want := segmentsTrain()
				if err := sendSegments(t, c, b, size, de); err != nil {
					t.Fatal(err)
				}
				if len(sock.datagrams) != 0 {
					t.Errorf("%d separate datagrams written, want none: the train goes out whole", len(sock.datagrams))
				}
				if len(sock.trains) != 1 {
					t.Fatalf("%d trains written, want 1", len(sock.trains))
				}
				got := sock.trains[0]
				if !bytes.Equal(got.b, b) || got.size != size || got.addr != tc.addr {
					t.Errorf("train = %d bytes, size %d, to %v; want %d bytes, size %d, to %v",
						len(got.b), got.size, got.addr, len(b), size, tc.addr)
				}
				// The counters of Send hold for a train: one packet per datagram.
				packets, sentBytes := tc.counted(c)
				if packets != int64(len(want)) || sentBytes != int64(len(b)) {
					t.Errorf("counted %d packets of %d bytes, want %d of %d", packets, sentBytes, len(want), len(b))
				}
			})
		})
	}
}

func TestSendSegmentsSocketDecliningATrainGetsSeparateDatagrams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de, sock := segmentsTestEndpoint(t)
		sock.refuse = true
		b, size, want := segmentsTrain()
		if err := sendSegments(t, c, b, size, de); err != nil {
			t.Fatal(err)
		}
		if len(sock.trains) != 0 {
			t.Errorf("%d trains written, want none", len(sock.trains))
		}
		// A socket that is no batching.Conn gets each datagram without headroom.
		if !slices.EqualFunc(sock.datagrams, want, bytes.Equal) {
			t.Errorf("datagrams = %d with lengths %v, want the %d datagrams of the train in order",
				len(sock.datagrams), lengths(sock.datagrams), len(want))
		}
		if got, want := c.metrics.outboundPacketsIPv4Total.Value(), int64(len(want)); got != want {
			t.Errorf("outboundPacketsIPv4Total = %d, want %d", got, want)
		}
		if got, want := c.metrics.outboundBytesIPv4Total.Value(), int64(len(b)); got != want {
			t.Errorf("outboundBytesIPv4Total = %d, want %d", got, want)
		}
	})
}

func TestSendSegmentsDERPGetsSeparateDatagrams(t *testing.T) {
	for _, withDirect := range []bool{false, true} {
		name := "derp only"
		if withDirect {
			name = "untrusted direct path mirrored to derp"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c, de, sock := segmentsTestEndpoint(t)
				writes := captureDERPDataWrites(c)
				de.mu.Lock()
				if !withDirect {
					de.bestAddr = addrQuality{} // no direct path: DERP only
				}
				de.trustBestAddrUntil = 0 // trust expired, so a direct path is mirrored
				de.mu.Unlock()
				b, size, want := segmentsTrain()
				if err := sendSegments(t, c, b, size, de); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				var got [][]byte
				for len(writes) > 0 {
					if wr := <-writes; !wr.isDisco {
						got = append(got, wr.b)
					}
				}
				if !slices.EqualFunc(got, want, bytes.Equal) {
					t.Errorf("DERP datagrams = %d with lengths %v, want the %d datagrams of the train in order",
						len(got), lengths(got), len(want))
				}
				wantTrains := 0
				if withDirect {
					wantTrains = 1
				}
				if len(sock.trains) != wantTrains {
					t.Errorf("%d trains written to the socket, want %d", len(sock.trains), wantTrains)
				}
			})
		})
	}
}

// A peer-relay address needs a Geneve header ahead of every datagram, so a
// train cannot go out whole: SendSegments splits it and the socket writes each
// datagram under its own header.
func TestSendSegmentsPeerRelayGetsGeneveDatagrams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de, sock := segmentsTestEndpoint(t)
		const vniValue = 7
		var vni packet.VirtualNetworkID
		vni.Set(vniValue)
		de.mu.Lock()
		de.bestAddr = addrQuality{ap: segmentsDirectAddr, vni: vni}
		de.mu.Unlock()
		b, size, want := segmentsTrain()
		if err := sendSegments(t, c, b, size, de); err != nil {
			t.Fatal(err)
		}
		if len(sock.trains) != 0 {
			t.Errorf("%d trains written, want none: a peer-relay address takes no train", len(sock.trains))
		}
		if len(sock.datagrams) != len(want) {
			t.Fatalf("%d datagrams written, want %d (lengths %v)",
				len(sock.datagrams), len(want), lengths(sock.datagrams))
		}
		for i, d := range sock.datagrams {
			if len(d) < packet.GeneveFixedHeaderLength {
				t.Errorf("datagram %d is %d bytes, shorter than a Geneve header", i, len(d))
				continue
			}
			var gh packet.GeneveHeader
			if err := gh.Decode(d); err != nil {
				t.Errorf("datagram %d: %v", i, err)
				continue
			}
			badHeader := gh.Version != 0 || gh.Control || gh.Protocol != packet.GeneveProtocolWireGuard
			if badHeader || gh.VNI.Get() != vniValue {
				t.Errorf("datagram %d: Geneve header = {version %d, control %v, protocol %#x, VNI %d}, "+
					"want {0, false, %#x, %d}",
					i, gh.Version, gh.Control, gh.Protocol, gh.VNI.Get(), packet.GeneveProtocolWireGuard, vniValue)
			}
			if payload := d[packet.GeneveFixedHeaderLength:]; !bytes.Equal(payload, want[i]) {
				t.Errorf("datagram %d: payload is %d bytes, want the %d bytes of train datagram %d",
					i, len(payload), len(want[i]), i)
			}
		}
		// The relay counters count the payloads, as Send does.
		if got, want := c.metrics.outboundPacketsPeerRelayIPv4Total.Value(), int64(len(want)); got != want {
			t.Errorf("outboundPacketsPeerRelayIPv4Total = %d, want %d", got, want)
		}
		if got, want := c.metrics.outboundBytesPeerRelayIPv4Total.Value(), int64(len(b)); got != want {
			t.Errorf("outboundBytesPeerRelayIPv4Total = %d, want %d", got, want)
		}
	})
}

// When the socket sends a train but has to turn UDP GSO off on the way
// (ErrUDPGSODisabled), magicsock passes up only the error of the socket's
// one-by-one retry and does not send the datagrams a second time.
func TestSendSegmentsGSODisabledReturnsTheRetryError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de, sock := segmentsTestEndpoint(t)
		errRetry := errors.New("retry failed")
		sock.trainErr = neterror.ErrUDPGSODisabled{OnLaddr: "test", RetryErr: errRetry}
		b, size, _ := segmentsTrain()
		err := sendSegments(t, c, b, size, de)
		if !errors.Is(err, errRetry) {
			t.Errorf("SendSegments error = %v, want the retry's error", err)
		}
		if _, ok := errors.AsType[neterror.ErrUDPGSODisabled](err); ok {
			t.Errorf("SendSegments error = %v, want the retry's error without the ErrUDPGSODisabled wrapper", err)
		}
		if len(sock.trains) != 1 || len(sock.datagrams) != 0 {
			t.Errorf("socket got %d trains and %d separate datagrams, want 1 train and nothing sent again",
				len(sock.trains), len(sock.datagrams))
		}
	})
}

// rebindingSocket is a batching socket that a rebind replaces and closes while
// it writes. It has only the methods a send uses.
type rebindingSocket struct {
	batching.Conn

	left   *[]byte // the first byte of each datagram that left, in order
	at     int     // the write the rebind happens during; 0 for none
	atErr  error   // what that write returns
	rebind func()
	writes int
}

func (*rebindingSocket) LocalAddr() net.Addr { return new(net.UDPAddr) }

// write is one write of the datagrams that start with these bytes. They leave
// unless it fails because the socket is closed.
func (s *rebindingSocket) write(datagrams ...byte) error {
	s.writes++
	var err error
	switch {
	case s.writes == s.at:
		s.rebind()
		err = s.atErr
	case s.at != 0 && s.writes > s.at:
		err = net.ErrClosed
	default: // an open socket takes the write
	}
	if !errors.Is(err, net.ErrClosed) {
		*s.left = append(*s.left, datagrams...)
	}
	return err
}

func (s *rebindingSocket) WriteBatchTo(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
	datagrams := make([]byte, len(buffs))
	for i, b := range buffs {
		datagrams[i] = b[offset]
	}
	return s.write(datagrams...)
}

// WriteSegmentsTo takes a train of one-byte datagrams.
func (s *rebindingSocket) WriteSegmentsTo(b []byte, _ int, _ netip.AddrPort) (bool, error) {
	return true, s.write(b...)
}

// When a rebind replaces the socket during a send, what did leave is not
// written again on the new socket.
func TestSendSegmentsRebindResendsOnlyWhatDidNotLeave(t *testing.T) {
	gsoOff := neterror.ErrUDPGSODisabled{OnLaddr: "the replaced socket"}
	batches := func(_ *testing.T, r *RebindingUDPConn, datagrams []byte) error {
		buffs := make([][]byte, len(datagrams))
		for i, b := range datagrams {
			buffs[i] = append(make([]byte, packet.GeneveFixedHeaderLength), b)
		}
		return r.WriteWireGuardBatchTo(0, buffs, epAddr{ap: segmentsDirectAddr}, packet.GeneveFixedHeaderLength)
	}
	train := func(t *testing.T, r *RebindingUDPConn, datagrams []byte) error {
		t.Helper()
		_, err := writeSegmentsTo(t, r, datagrams, 1, epAddr{ap: segmentsDirectAddr})
		return err
	}
	for _, tc := range []struct {
		name   string
		send   func(*testing.T, *RebindingUDPConn, []byte) error
		count  int   // datagrams sent
		at     int   // the write the rebind happens during
		atErr  error // what that write returns
		gsoOff bool  // the send reports that UDP GSO turned off
	}{
		{"first batch turns UDP GSO off", batches, batching.MaximumWriteBatchSize + 1, 1, gsoOff, true},
		{"second batch fails", batches, batching.MaximumWriteBatchSize + 1, 2, net.ErrClosed, false},
		{"train turns UDP GSO off", train, 3, 1, gsoOff, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var conn RebindingUDPConn
			use := func(s *rebindingSocket) {
				conn.mu.Lock()
				defer conn.mu.Unlock()
				conn.setConnLocked([]nettype.PacketConn{s}, 1, "udp4", nil)
			}
			var left []byte
			next := &rebindingSocket{left: &left}
			use(&rebindingSocket{left: &left, at: tc.at, atErr: tc.atErr, rebind: func() { use(next) }})
			datagrams := make([]byte, tc.count)
			for i := range datagrams {
				datagrams[i] = byte(i)
			}
			err := tc.send(t, &conn, datagrams)
			if _, off := errors.AsType[neterror.ErrUDPGSODisabled](err); off != tc.gsoOff || (err != nil && !off) {
				t.Errorf("send error = %v, want UDP GSO reported off: %t, and no other error", err, tc.gsoOff)
			}
			if !bytes.Equal(left, datagrams) {
				t.Errorf("%d datagrams left, want the %d sent, each once and in order", len(left), len(datagrams))
			}
		})
	}
}

func lengths(bufs [][]byte) []int {
	out := make([]int, len(bufs))
	for i, b := range bufs {
		out[i] = len(b)
	}
	return out
}
