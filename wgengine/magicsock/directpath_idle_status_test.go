// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
)

// idleTestStatus is the peer's status as Conn.UpdateStatus reports it, with or
// without the DERP home that a real peer has. The home is set only for the read.
func idleTestStatus(c *Conn, de *endpoint, derpHome bool) *ipnstate.PeerStatus {
	if derpHome {
		de.mu.Lock()
		de.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
		de.mu.Unlock()
		defer func() {
			de.mu.Lock()
			de.derpAddr = netip.AddrPort{}
			de.mu.Unlock()
		}()
	}
	sb := &ipnstate.StatusBuilder{WantPeers: true}
	c.UpdateStatus(sb)
	return sb.Status().Peer[de.publicKey]
}

// A peer that restarts with a new disco key loses its path, and its first fresh
// direct pong validates a new one before any data packet goes out. From that
// pong until the trust ends, the status must show the path as current, so that
// a caller reading CurAddr (shunpike's Path) plans the first stream on it. A
// path that is not validated, or whose trust has ended, must still read as none.
// Without DirectPathRecovery the status stays upstream's: empty until a send.
func TestDirectPathStatusShowsAValidatedPathBeforeAnyDataIsSent(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, derpHome := range []bool{true, false} {
		name := "derp-home"
		if !derpHome {
			name = "no-derp-home"
		}
		t.Run(name, func(t *testing.T) {
			recoverySynctest(t, func(t *testing.T) {
				addr := netip.MustParseAddrPort("192.0.2.2:5678")
				c, de, _ := recoveryTestEndpoint(t, true)
				de.mu.Lock()
				de.clearBestAddrLocked() // the new disco key dropped the old path
				de.lastSendExt = 0
				de.endpointState[addr] = &endpointState{}
				de.mu.Unlock()

				if got := idleTestStatus(c, de, derpHome).CurAddr; got != "" {
					t.Fatalf("before any pong: CurAddr=%q, want empty", got)
				}

				recoveryTestPong(t, de, addr, mono.Now(), 0)
				de.mu.Lock()
				sent := !de.lastSendExt.IsZero()
				de.mu.Unlock()
				if sent {
					t.Fatal("the test sent data: it no longer covers a path validated before the first send")
				}
				ps := idleTestStatus(c, de, derpHome)
				if ps.CurAddr != addr.String() {
					t.Errorf("after the validating pong, no data sent: CurAddr=%q, want %q", ps.CurAddr, addr)
				}
				if !ps.LastWrite.IsZero() || ps.Active {
					t.Errorf("no data sent: LastWrite=%v Active=%t, want zero and false", ps.LastWrite, ps.Active)
				}

				de.mu.Lock()
				de.trustBestAddrUntil = mono.Now().Add(-time.Second)
				de.mu.Unlock()
				if got := idleTestStatus(c, de, derpHome).CurAddr; got != "" {
					t.Errorf("after the trust ended: CurAddr=%q, want empty", got)
				}
			})
		})
	}
	t.Run("option-off", func(t *testing.T) {
		recoverySynctest(t, func(t *testing.T) {
			c, de, _ := recoveryTestEndpoint(t, false) // a trusted direct best address, no send
			if got := idleTestStatus(c, de, true).CurAddr; got != "" {
				t.Errorf("DirectPathRecovery off, no data sent: CurAddr=%q, want empty (upstream)", got)
			}
		})
	})
}
