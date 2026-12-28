// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"slices"
	"testing"

	"tailscale.com/net/packet"
)

// TestHandshakeRetryPartition checks batchContainsHandshakeRetry on every value
// of a packet's first byte with every value of its fourth, which holds the retry
// bit, on every value of the two bytes between them, on packets too short to hold
// a message type, and on every batch of up to three packets of the classes below.
func TestHandshakeRetryPartition(t *testing.T) {
	// A retried handshake is an initiation (1) or a response (2) whose
	// little-endian first word has only the retry bit set besides.
	isRetry := func(p []byte) bool {
		return len(p) >= 4 && (p[0] == 1 || p[0] == 2) && p[1] == 0 && p[2] == 0 && p[3] == 0x80
	}
	header := func(b0, b1, b2, b3 byte) []byte {
		p := make([]byte, 48)
		p[0], p[1], p[2], p[3] = b0, b1, b2, b3
		return p
	}
	check := func(payloads ...[]byte) {
		t.Helper()
		want := slices.ContainsFunc(payloads, isRetry)
		got := batchContainsHandshakeRetry(batchOf(payloads...), packet.GeneveFixedHeaderLength)
		if got == want {
			return
		}
		heads := make([][]byte, len(payloads))
		for i, p := range payloads {
			heads[i] = p[:min(4, len(p))]
		}
		t.Fatalf("header % x: batchContainsHandshakeRetry = %t, want %t", heads, got, want)
	}

	for b0 := range 256 {
		for b3 := range 256 {
			check(header(byte(b0), 0, 0, byte(b3)))
		}
	}
	for _, b0 := range []byte{1, 2} {
		for v := range 256 {
			check(header(b0, byte(v), 0, 0x80))
			check(header(b0, 0, byte(v), 0x80))
		}
		for length := range 5 {
			check(header(b0, 0, 0, 0x80)[:length])
		}
	}

	classes := [][]byte{
		header(1, 0, 0, 0x80), // initiation retry
		header(2, 0, 0, 0x80), // response retry
		header(1, 0, 0, 0),    // initiation
		header(2, 0, 0, 0),    // response
		header(3, 0, 0, 0x80), // cookie reply with the bit set
		header(4, 0, 0, 0x80), // transport data with the bit set
		quicShortHeaderPacket(),
		{1, 0, 0}, // too short for a message type
	}
	var batches func(batch [][]byte)
	batches = func(batch [][]byte) {
		check(batch...)
		if len(batch) == 3 {
			return
		}
		for _, p := range classes {
			batches(append(batch, p))
		}
	}
	batches(nil)
}
