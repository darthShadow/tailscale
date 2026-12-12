// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"tailscale.com/net/neterror"
)

type recordedMsg struct {
	buffers [][]byte // the slice headers; the bytes are the caller's
	gso     int      // UDP_SEGMENT size, 0 if the message has none
	addr    netip.AddrPort
}

// recordingWriter is an xnetBatchReaderWriter that records every message handed
// to WriteBatch, and optionally fails the first call with an error that
// disables UDP GSO.
type recordingWriter struct {
	calls     [][]recordedMsg
	failFirst bool
}

func (*recordingWriter) ReadBatch([]ipv6.Message, int) (int, error) { return 0, nil }

func (f *recordingWriter) WriteBatch(msgs []ipv6.Message, _ int) (int, error) {
	rec := make([]recordedMsg, len(msgs))
	for i, m := range msgs {
		ua, ok := m.Addr.(*net.UDPAddr)
		if !ok {
			return 0, fmt.Errorf("recordingWriter: message %d has a %T address, want *net.UDPAddr", i, m.Addr)
		}
		rec[i] = recordedMsg{buffers: slices.Clone(m.Buffers), addr: ua.AddrPort()}
		if data, _ := getDataFromControl(m.OOB, unix.SOL_UDP, unix.UDP_SEGMENT, 2); len(data) >= 2 {
			rec[i].gso = int(binary.NativeEndian.Uint16(data))
		}
	}
	f.calls = append(f.calls, rec)
	if f.failFirst && len(f.calls) == 1 {
		return 0, &os.SyscallError{Syscall: "sendmmsg", Err: unix.EIO}
	}
	return len(msgs), nil
}

// writeSegmentsTo calls WriteSegmentsTo through an interface, so these tests
// build, and fail, on a tree that has no such method.
func writeSegmentsTo(
	t *testing.T, c *linuxBatchingConn, train []byte, size int, addr netip.AddrPort,
) (sent bool, err error) {
	t.Helper()
	w, ok := any(c).(interface {
		WriteSegmentsTo(train []byte, segSize int, addr netip.AddrPort) (bool, error)
	})
	if !ok {
		t.Fatal("linuxBatchingConn has no WriteSegmentsTo")
	}
	sent, err = w.WriteSegmentsTo(train, size, addr)
	if err != nil {
		return sent, fmt.Errorf("WriteSegmentsTo: %w", err)
	}
	return sent, nil
}

func newSegmentsTestConn(t *testing.T, xpc xnetBatchReaderWriter) *linuxBatchingConn {
	t.Helper()
	uc, err := net.ListenUDP("udp4", nil) // for pc.LocalAddr() in the error path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	c := &linuxBatchingConn{
		pc:  uc,
		xpc: xpc,
		msgsPool: sync.Pool{New: func() any {
			ua := &net.UDPAddr{IP: make([]byte, 16)}
			msgs := make([]ipv6.Message, MaximumWriteBatchSize)
			for i := range msgs {
				msgs[i].Buffers = make([][]byte, 1)
				msgs[i].Addr = ua
				msgs[i].OOB = make([]byte, controlMessageSize)
			}
			return &msgsBatch{writeBatchToUDPAddr: ua, msgs: msgs}
		}},
	}
	c.txOffload.Store(true)
	return c
}

// segmentsOf returns a train of the given datagram lengths, each datagram
// filled with its own byte, and the datagrams.
func segmentsOf(lens ...int) (train []byte, dgrams [][]byte) {
	for i, n := range lens {
		d := bytes.Repeat([]byte{byte('a' + i)}, n)
		dgrams = append(dgrams, d)
		train = append(train, d...)
	}
	return train, dgrams
}

var segmentsTestAddr = netip.MustParseAddrPort("192.0.2.1:41641")

func Test_linuxBatchingConn_WriteSegmentsTo_oneMessage(t *testing.T) {
	tests := []struct {
		name    string
		lens    []int
		wantGSO int
		addr    netip.AddrPort
	}{
		{"three datagrams, short tail", []int{1200, 1200, 800}, 1200, segmentsTestAddr},
		{"equal datagrams", []int{1200, 1200, 1200, 1200}, 1200, segmentsTestAddr},
		{"one datagram carries no segment size", []int{900}, 0, segmentsTestAddr},
		{
			"a link-local IPv6 address keeps its zone",
			[]int{1200, 800},
			1200,
			netip.MustParseAddrPort("[fe80::1%eth0]:41641"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xpc := &recordingWriter{}
			c := newSegmentsTestConn(t, xpc)
			train, _ := segmentsOf(tt.lens...)

			sent, err := writeSegmentsTo(t, c, train, 1200, tt.addr)
			if !sent || err != nil {
				t.Fatalf("WriteSegmentsTo = %v, %v; want true, nil", sent, err)
			}
			if len(xpc.calls) != 1 || len(xpc.calls[0]) != 1 {
				t.Fatalf("WriteBatch calls = %d, want 1 call with 1 message", len(xpc.calls))
			}
			msg := xpc.calls[0][0]
			if len(msg.buffers) != 1 || !bytes.Equal(msg.buffers[0], train) {
				t.Fatalf("message has %d iovecs, want 1 holding the whole train", len(msg.buffers))
			}
			if &msg.buffers[0][0] != &train[0] {
				t.Error("the train was copied; want it passed to the kernel as it is")
			}
			if msg.gso != tt.wantGSO || msg.addr != tt.addr {
				t.Errorf("message gso %d to %v, want gso %d to %v", msg.gso, msg.addr, tt.wantGSO, tt.addr)
			}
		})
	}
}

func Test_linuxBatchingConn_WriteSegmentsTo_declines(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*linuxBatchingConn)
		lens  []int
		size  int
	}{
		{"udp gso off", func(c *linuxBatchingConn) { c.txOffload.Store(false) }, []int{1200, 1200}, 1200},
		{"sentinel tail workaround on", func(c *linuxBatchingConn) {
			var b atomic.Bool
			b.Store(true)
			c.neverGSOEqualTail = &b
		}, []int{1200, 1200}, 1200},
		{"zero segment size", nil, []int{1200, 1200}, 0},
		{"segment size above 16 bits", nil, []int{1200, 1200}, 1 << 16},
		{"empty train", nil, nil, 1200},
		{"more segments than UDP GSO takes", nil, slices.Repeat([]int{10}, udpSegmentMaxDatagrams+1), 10},
		{"longer than one datagram can be", nil, slices.Repeat([]int{1400}, 47), 1400}, // 65,800 bytes
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xpc := &recordingWriter{}
			c := newSegmentsTestConn(t, xpc)
			if tt.setup != nil {
				tt.setup(c)
			}
			train, _ := segmentsOf(tt.lens...)
			sent, err := writeSegmentsTo(t, c, train, tt.size, segmentsTestAddr)
			if sent || err != nil {
				t.Errorf("WriteSegmentsTo = %v, %v; want false, nil", sent, err)
			}
			if len(xpc.calls) != 0 {
				t.Errorf("%d WriteBatch calls, want none: nothing is written when it declines", len(xpc.calls))
			}
		})
	}
}

// When the kernel refuses a GSO message, the datagrams go out one by one and
// GSO stays off, as for WriteBatchTo.
func Test_linuxBatchingConn_WriteSegmentsTo_gsoDisabledRetry(t *testing.T) {
	xpc := &recordingWriter{failFirst: true}
	c := newSegmentsTestConn(t, xpc)
	train, dgrams := segmentsOf(1200, 1200, 800)

	sent, err := writeSegmentsTo(t, c, train, 1200, segmentsTestAddr)
	if !sent {
		t.Error("sent = false after a write that was attempted, want true")
	}
	gsoErr, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
	if !ok {
		t.Fatalf("err = %v, want ErrUDPGSODisabled", err)
	}
	if gsoErr.RetryErr != nil {
		t.Errorf("RetryErr = %v, want nil: the datagrams went out", gsoErr.RetryErr)
	}
	if c.txOffload.Load() {
		t.Error("txOffload still on after the kernel refused GSO")
	}
	if len(xpc.calls) != 2 {
		t.Fatalf("%d WriteBatch calls, want 2: the GSO message, then the datagrams", len(xpc.calls))
	}
	if len(xpc.calls[0]) != 1 || len(xpc.calls[1]) != len(dgrams) {
		t.Fatalf("calls carry %d and %d messages, want 1 and %d", len(xpc.calls[0]), len(xpc.calls[1]), len(dgrams))
	}
	for i, msg := range xpc.calls[1] {
		alone := len(msg.buffers) == 1 && bytes.Equal(msg.buffers[0], dgrams[i])
		if !alone || msg.gso != 0 || msg.addr != segmentsTestAddr {
			t.Errorf("retry message %d: %d iovecs, gso %d, to %v; want datagram %d alone, to %v",
				i, len(msg.buffers), msg.gso, msg.addr, i, segmentsTestAddr)
		}
	}

	// With GSO off, the next train is declined, not sent.
	if sent, err := writeSegmentsTo(t, c, train, 1200, segmentsTestAddr); sent || err != nil {
		t.Errorf("after the disable: WriteSegmentsTo = %v, %v; want false, nil", sent, err)
	}
}

// A train written through a real socket reaches the receiver as the same
// datagrams, in order.
func Test_linuxBatchingConn_WriteSegmentsTo_loopback(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rx.Close() }()
	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Close() }()
	c, ok := TryUpgradeToConn(tx, "udp4", "", nil).(*linuxBatchingConn)
	if !ok {
		t.Fatal("TryUpgradeToConn did not return a linuxBatchingConn")
	}
	if !c.txOffload.Load() {
		t.Skip("this kernel has no UDP GSO (UDP_SEGMENT)")
	}
	dst := netip.MustParseAddrPort(rx.LocalAddr().String())

	train, want := segmentsOf(1200, 1200, 1200, 700)
	sent, err := writeSegmentsTo(t, c, train, 1200, dst)
	if !sent || err != nil {
		t.Fatalf("WriteSegmentsTo = %v, %v; want true, nil", sent, err)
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
