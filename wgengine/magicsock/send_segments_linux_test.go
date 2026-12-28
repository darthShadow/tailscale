// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"

	"tailscale.com/hostinfo"
	"tailscale.com/net/batching"
	"tailscale.com/net/netns"
	"tailscale.com/types/nettype"
)

// loopbackConn returns a Conn on real sockets and a receiver on 127.0.0.1.
func loopbackConn(t *testing.T) (*Conn, *net.UDPConn) {
	t.Helper()
	// A process without CAP_NET_ADMIN or CAP_NET_RAW cannot set SO_MARK, so netns
	// binds the Conn's socket to the default-route interface, and a send to
	// 127.0.0.1 leaves that interface instead of reaching the loopback receiver.
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	c := newConfiguredTestConn(t, Options{})
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rx.Close() })
	return c, rx
}

// wantDatagrams reads want from rx, in order.
func wantDatagrams(t *testing.T, rx *net.UDPConn, want [][]byte) {
	t.Helper()
	if err := rx.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	for i, w := range want {
		n, _, err := rx.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("datagram %d of %d: %v", i, len(want), err)
		}
		if !bytes.Equal(buf[:n], w) {
			t.Errorf("datagram %d is %d bytes starting %q, want %d bytes of %q", i, n, buf[:min(n, 1)], len(w), w[:1])
		}
	}
}

// A train of more datagrams than one batch holds leaves in batches: the real
// socket declines a train this long, so each datagram takes its own message.
func TestSendSegmentsLongerThanABatch(t *testing.T) {
	const size, count = 8, batching.MaximumWriteBatchSize + 1
	b := make([]byte, 0, count*size)
	want := make([][]byte, 0, count)
	for i := range count {
		want = append(want, bytes.Repeat([]byte{byte(i)}, size))
		b = append(b, want[i]...)
	}
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy endpoint=%t", lazy), func(t *testing.T) {
			c, rx := loopbackConn(t)
			dst := netip.MustParseAddrPort(rx.LocalAddr().String())
			var ep wgconn.Endpoint = &lazyEndpoint{c: c, src: epAddr{ap: dst}}
			if !lazy {
				ep = segmentsPeer(t, c, dst)
			}
			if err := sendSegments(t, c, b, size, ep); err != nil {
				t.Fatal(err)
			}
			wantDatagrams(t, rx, want)
		})
	}
}

// A train written through the Conn's real socket, the one TryUpgradeToConn made,
// reaches a receiver as the same datagrams in order.
func TestWriteSegmentsToUsesTheBatchingSocket(t *testing.T) {
	if runtime.GOOS == "android" || strings.HasPrefix(hostinfo.GetOSVersion(), "2.") {
		t.Skip("TryUpgradeToConn leaves the socket plain on Android and Linux 2.x")
	}
	c, rx := loopbackConn(t)
	dst := netip.MustParseAddrPort(rx.LocalAddr().String())
	if _, pconn := c.pconn4.sendConn(0); !isSegmentWriter(pconn) {
		t.Fatalf("the Conn's socket, a %T, is no batching.SegmentWriter", pconn)
	}

	b, size, want := segmentsTrain()
	sent, err := writeSegmentsTo(t, &c.pconn4, b, size, epAddr{ap: dst})
	if err != nil {
		t.Fatal(err)
	}
	if !sent {
		t.Skip("the socket cannot send UDP GSO on this kernel")
	}
	wantDatagrams(t, rx, want)
}

func isSegmentWriter(pconn nettype.PacketConn) bool {
	_, ok := pconn.(batching.SegmentWriter)
	return ok
}
