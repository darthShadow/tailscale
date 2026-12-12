// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"errors"
	"sync"

	"github.com/tailscale/wireguard-go/conn"

	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
)

// segTrain is a run of datagrams laid out back to back in one buffer. Every
// datagram is size bytes long except the last, which may be shorter.
type segTrain struct {
	b    []byte
	size int
}

func (t segTrain) datagrams() int { return (len(t.b) + t.size - 1) / t.size }

// splitBuffs holds the datagrams of a [segTrain] in separate buffers, each with
// [packet.GeneveFixedHeaderLength] bytes of headroom ahead of it.
type splitBuffs struct {
	buffs   [][]byte
	backing []byte
}

var splitBuffsPool = sync.Pool{New: func() any { return new(splitBuffs) }}

// split copies t into a pooled [splitBuffs]. The caller must release it once
// the send that used it has returned.
func (t segTrain) split() *splitBuffs {
	const headroom = packet.GeneveFixedHeaderLength
	pooled, ok := splitBuffsPool.Get().(*splitBuffs)
	if !ok {
		pooled = new(splitBuffs)
	}
	total := len(t.b) + t.datagrams()*headroom
	if cap(pooled.backing) < total {
		pooled.backing = make([]byte, total)
	}
	pooled.buffs = pooled.buffs[:0]
	used := 0
	for off := 0; off < len(t.b); off += t.size {
		seg := t.b[off:min(off+t.size, len(t.b))]
		buf := pooled.backing[used : used+headroom+len(seg) : used+headroom+len(seg)]
		copy(buf[headroom:], seg)
		pooled.buffs = append(pooled.buffs, buf)
		used += len(buf)
	}
	return pooled
}

func (sb *splitBuffs) release() {
	clear(sb.buffs)
	splitBuffsPool.Put(sb)
}

var errBadTrain = errors.New("magicsock: SendSegments needs a non-empty train and a positive segment size")

// SendSegments is [Conn.Send] for a train of datagrams that sit back to back
// in b: every datagram is size bytes long except the last, which may be
// shorter. b carries no headroom, and SendSegments borrows b only until
// it returns.
//
// When ep's best path is a direct UDP address on a socket that can send UDP
// GSO, SendSegments writes b as one GSO message and copies nothing. Every
// other path, such as DERP, a peer relay (which needs a Geneve header ahead of
// each datagram) or a socket without GSO, gets the datagrams in separate
// buffers, as Send would pass them.
//
// The datagrams are not WireGuard handshakes, so none is mirrored to DERP as a
// handshake retry.
func (c *Conn) SendSegments(b []byte, size int, ep conn.Endpoint) (err error) {
	if size <= 0 || len(b) == 0 {
		return errBadTrain
	}
	train := segTrain{b: b, size: size}
	peer, ok := ep.(*endpoint)
	if !ok {
		sb := train.split()
		defer sb.release()
		return c.SendTo(0, sb.buffs, ep, packet.GeneveFixedHeaderLength)
	}
	n := int64(train.datagrams())
	defer func() {
		if err != nil {
			c.metrics.outboundPacketsDroppedErrors.Add(n)
		}
	}()
	metricSendData.Add(n)
	if c.networkDown() {
		metricSendDataNetworkDown.Add(n)
		return errNetworkDown
	}
	return peer.sendTrain(0, &train)
}

// sendUDPTrain is [Conn.sendUDPBatch] for a [segTrain]. sent is false, and
// nothing went out, if the socket cannot send tr as one GSO message; the
// caller then sends the datagrams with sendUDPBatch.
func (c *Conn) sendUDPTrain(flow int, addr epAddr, tr *segTrain) (sent bool, err error) {
	if !hasUDPTransport {
		return false, nil
	}
	gen := c.localDenyGen()
	if addr.ap.Addr().Is6() {
		sent, err = c.pconn6.WriteSegmentsTo(flow, tr.b, tr.size, addr)
	} else {
		sent, err = c.pconn4.WriteSegmentsTo(flow, tr.b, tr.size, addr)
	}
	if err != nil {
		if errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err); ok {
			c.logf("magicsock: %s", errGSO.Error())
			err = errGSO.RetryErr
		} else {
			c.maybeRebindOnSendError(gen, addr.ap.Addr(), err)
		}
	}
	return sent, err
}

// WriteSegmentsTo is [RebindingUDPConn.WriteWireGuardBatchTo] for a train of
// datagrams in one buffer, with no Geneve header. sent is false, and nothing
// went out, if addr needs a Geneve header or the socket is not a
// [batching.SegmentWriter] that can send train as one message.
func (c *RebindingUDPConn) WriteSegmentsTo(flow int, b []byte, size int, addr epAddr) (sent bool, err error) {
	if addr.vni.IsSet() {
		return false, nil
	}
	for {
		i, pconn := c.sendConn(flow)
		w, ok := pconn.(batching.SegmentWriter)
		if !ok {
			return false, nil
		}
		sent, err = w.WriteSegmentsTo(b, size, addr.ap)
		if err != nil && pconn != c.currentConn(i) && !onlyTurnedGSOOff(err) {
			continue
		}
		return sent, err //nolint:wrapcheck // per-packet send: a wrap allocates on every failure
	}
}
