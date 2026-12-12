// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
)

// This file sends every short series of datagram trains through the real send
// code to a small model of the kernel's UDP send, for every kind of kernel
// answer that the code handles.

// answeringKernel answers sendmmsg as Linux does: it stops at the first message it
// cannot send, and reports the error only if that message is the first.
type answeringKernel struct {
	mtu       int  // largest datagram that fits the path
	gso       bool // the device can send segmented trains
	oldKernel bool // an oversized train gets EINVAL instead of EMSGSIZE
	oneByOne  bool // each call takes one message

	delivered [][]byte
}

func (*answeringKernel) ReadBatch([]ipv6.Message, int) (int, error) { return 0, nil }

func (k *answeringKernel) send(m ipv6.Message) error {
	b := slices.Concat(m.Buffers...)
	size := len(b)
	if data, _ := getDataFromControl(m.OOB, unix.SOL_UDP, unix.UDP_SEGMENT, 2); len(data) >= 2 {
		size = int(binary.NativeEndian.Uint16(data))
		switch {
		case !k.gso:
			return unix.EIO
		case size > k.mtu && k.oldKernel:
			return unix.EINVAL
		case (len(b)+size-1)/size > udpSegmentMaxDatagrams:
			return unix.EINVAL
		}
	}
	if len(k.delivered) > 1000 {
		return unix.ENOBUFS // a send that never ends must not fill the memory
	}
	if min(size, len(b)) > k.mtu {
		return unix.EMSGSIZE
	}
	k.delivered = append(k.delivered, slices.Collect(slices.Chunk(b, max(size, 1)))...)
	return nil
}

func (k *answeringKernel) WriteBatch(msgs []ipv6.Message, _ int) (int, error) {
	for i, m := range msgs {
		if k.oneByOne && i == 1 {
			return i, nil
		}
		if err := k.send(m); err != nil {
			if i > 0 {
				return i, nil
			}
			return 0, &os.SyscallError{Syscall: "sendmmsg", Err: err}
		}
	}
	return len(msgs), nil
}

type datagramTrain struct{ count, size, tail int }

func (s datagramTrain) datagrams(seed byte) (train []byte, dgrams [][]byte) {
	for i := range s.count {
		n := s.size
		if i == s.count-1 {
			n = s.tail
		}
		d := make([]byte, n)
		for j := range d {
			d[j] = seed + byte(i*31+j)
		}
		dgrams = append(dgrams, d)
		train = append(train, d...)
	}
	return train, dgrams
}

// declined reports whether the train holds more datagrams, or more bytes, than
// WriteSegmentsTo sends as one message.
func (s datagramTrain) declined(addr netip.AddrPort) bool {
	most := maxIPv6PayloadLen
	if addr.Addr().Is4() {
		most = maxIPv4PayloadLen
	}
	return s.count > udpSegmentMaxDatagrams || (s.count-1)*s.size+s.tail > most
}

// sendTrainAsConn sends a train as Conn.SendSegments does: as one message, or as
// separate datagrams if the socket declines.
func sendTrainAsConn(c *linuxBatchingConn, train []byte, dgrams [][]byte, size int, addr netip.AddrPort) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	sent, err := c.WriteSegmentsTo(train, size, addr)
	if !sent {
		buffs := make([][]byte, len(dgrams))
		for i, d := range dgrams {
			buffs[i] = append(make([]byte, packet.GeneveFixedHeaderLength), d...)
		}
		err = c.WriteBatchTo(buffs, addr, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
	}
	if e, ok := errors.AsType[neterror.ErrUDPGSODisabled](err); ok {
		err = e.RetryErr // as Conn.sendUDPTrain and Conn.sendUDPBatch do
	}
	return err
}

func Test_linuxBatchingConn_everyKernelAnswer(t *testing.T) {
	// At most MaximumWriteBatchSize datagrams: WriteBatchTo's contract ends there.
	shapes := []datagramTrain{
		{1, 1200, 1200},
		{1, 1200, 300},
		{2, 1200, 1200},
		{3, 1200, 300},
		{17, 1200, 1200},
		{54, 1200, 700},
		{55, 1200, 1200},
		{64, 500, 500},
		{65, 500, 500},
		{100, 1200, 1},
		{128, 1200, 1200},
	}
	addrs := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:41641"), netip.MustParseAddrPort("[2001:db8::1]:41641"),
	}
	ran, failures := 0, map[string]string{}
	for bits := range 1 << 4 {
		for _, addr := range addrs {
			for i := range len(shapes) * len(shapes) {
				k := &answeringKernel{mtu: 1500, gso: bits&1 != 0, oldKernel: bits&2 != 0, oneByOne: bits&4 != 0}
				if bits&8 != 0 {
					k.mtu = 1000 // the path shrank below the sender's packet size
				}
				c := newSegmentsTestConn(t, k)
				ran++
				// Two trains in a row: the second reuses the first one's pooled
				// messages and whatever the first changed about the socket.
				for n, s := range []datagramTrain{shapes[i/len(shapes)], shapes[i%len(shapes)]} {
					train, dgrams := s.datagrams(byte(n + 1))
					k.delivered = nil
					err := sendTrainAsConn(c, train, dgrams, s.size, addr)
					fits := !slices.ContainsFunc(dgrams, func(d []byte) bool { return len(d) > k.mtu })
					// A declined train goes out through upstream's WriteBatchTo,
					// which passes on the EINVAL an old kernel gives for an
					// oversized segmented message.
					want := unix.EMSGSIZE
					if k.gso && k.oldKernel && s.declined(addr) {
						want = unix.EINVAL
					}
					var why string
					switch {
					case fits && err != nil:
						why = fmt.Sprintf("every datagram fits, got %v", err)
					case fits && !slices.EqualFunc(k.delivered, dgrams, slices.Equal[[]byte]):
						why = fmt.Sprintf("delivered %d datagrams, want these %d once, in order",
							len(k.delivered), len(dgrams))
					case !fits && !errors.Is(err, want):
						why = fmt.Sprintf("a datagram is too big for the path, got %v, want %s",
							err, unix.ErrnoName(want))
					case len(k.delivered) > len(dgrams):
						why = "a datagram was sent twice"
					default:
						continue
					}
					key := fmt.Sprintf("%s [train %d of 2]", why, n+1)
					if failures[key] == "" {
						failures[key] = fmt.Sprintf("gso=%t oldKernel=%t oneByOne=%t mtu=%d addr=%v train=%+v",
							k.gso, k.oldKernel, k.oneByOne, k.mtu, addr, s)
					}
				}
			}
		}
	}
	t.Logf("ran=%d kinds of failure=%d", ran, len(failures))
	for why, example := range failures {
		t.Errorf("%s: %s", why, example)
	}
}
