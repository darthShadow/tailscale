// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/netns"
)

// A train written through the Conn's real socket, the one TryUpgradeToConn made,
// reaches a receiver as the same datagrams in order.
func TestWriteSegmentsToUsesTheBatchingSocket(t *testing.T) {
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
	defer func() { _ = rx.Close() }()
	dst := netip.MustParseAddrPort(rx.LocalAddr().String())

	b, size, want := segmentsTrain()
	sent, err := writeSegmentsTo(t, &c.pconn4, b, size, epAddr{ap: dst})
	if err != nil {
		t.Fatal(err)
	}
	if !sent {
		t.Skip("the socket cannot send UDP GSO on this kernel")
	}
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
