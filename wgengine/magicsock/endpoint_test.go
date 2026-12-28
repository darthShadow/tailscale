// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"

	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
	"tailscale.com/types/views"
	"tailscale.com/util/ringlog"
)

// recoveryTestWall is a wall time outside any synctest bubble, after mono's
// epoch.
var recoveryTestWall = time.Now()

// recoveryTestClock runs first in a synctest bubble. mono.Now derives its epoch
// from package initialization outside the bubble, and a bubble's fake clock
// starts before it. Move the fake clock forward so mono's zero sentinel stays
// past.
func recoveryTestClock() {
	time.Sleep(time.Until(recoveryTestWall))
}

func recoveryTestTimeouts(t *testing.T) {
	t.Helper()
	oldTimeout, oldInterval := pingTimeoutDuration, discoPingInterval
	pingTimeoutDuration, discoPingInterval = 5*time.Second, 5*time.Second
	t.Cleanup(func() { pingTimeoutDuration, discoPingInterval = oldTimeout, oldInterval })
}

// validatedPath is one call of Options.DirectPathFunc that brought fresh trust
// or switched the address (DirectPath.Changed).
type validatedPath struct {
	peer  key.NodePublic
	addr  netip.AddrPort
	disco key.DiscoPublic
}

// recoveryTestDisco is the disco key recoveryTestPong's pongs arrive under.
var recoveryTestDisco = key.NewDisco().Public()

func recoveryTestEndpoint(t *testing.T, enabled bool) (*Conn, *endpoint, chan validatedPath) {
	t.Helper()
	validated := make(chan validatedPath, 16)
	c, de := recoveryTestEndpointFunc(t, enabled, func(peer key.NodePublic, p DirectPath) {
		if p.Changed {
			validated <- validatedPath{peer, p.Addr, p.Disco}
		}
	})
	return c, de, validated
}

func recoveryTestEndpointFunc(t *testing.T, enabled bool, publish func(key.NodePublic, DirectPath)) (*Conn, *endpoint) {
	t.Helper()
	return recoveryTestEndpointListener(t, enabled, publish, idlePacketListener{})
}

// recoveryTestEndpointListener is recoveryTestEndpointFunc with the Conn's
// sockets bound through listener.
func recoveryTestEndpointListener(
	t *testing.T, enabled bool, publish func(key.NodePublic, DirectPath), listener nettype.PacketListener,
) (*Conn, *endpoint) {
	t.Helper()
	return recoveryTestEndpointOptions(t, Options{
		DirectPathRecovery: enabled,
		DirectPathFunc:     publish,
	}, listener)
}

// recoveryTestEndpointOptions is recoveryTestEndpointListener for a Conn with
// opts.
func recoveryTestEndpointOptions(t *testing.T, opts Options, listener nettype.PacketListener) (*Conn, *endpoint) {
	t.Helper()
	c := newListenerTestConn(t, opts, listener)
	c.mu.Lock()
	node := (&tailcfg.Node{
		ID:        1,
		Key:       key.NewNode().Public(),
		DiscoKey:  key.NewDisco().Public(),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1234")},
	}).View()
	c.upsertPeerLocked(node, debugFlags{}, 1)
	de, ok := c.peerMap.endpointForNodeKey(node.Key())
	c.endpointsUpdateActive = true // Observe ReSTUN's coalescing state without starting netcheck.
	c.mu.Unlock()
	if !ok {
		t.Fatal("missing peer")
	}
	t.Cleanup(func() {
		c.mu.Lock()
		c.endpointsUpdateActive = false
		c.mu.Unlock()
	})
	synctest.Wait()
	de.mu.Lock()
	// Adding the peer armed its probe timer. Start each test without one.
	de.stopHeartbeatLocked()
	de.idleBackoff = 0
	for tx, sp := range de.sentPing {
		sp.timer.Stop()
		delete(de.sentPing, tx)
	}
	now := mono.Now()
	de.bestAddr = addrQuality{ap: node.Endpoints().At(0), latency: 50 * time.Millisecond}
	de.bestAddrAt = now
	de.bestAddrSince = now.Add(-2 * time.Second)
	de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
	de.pathDisco = recoveryTestDisco
	if c.directPathRecovery {
		// The path's last accepted pong is now: its silence window ends in 2.5 s.
		de.liveUntil = now.Add(directPathSilenceWindow)
		de.armSilenceTimerLocked(de.bestAddr.epAddr, now, de.liveUntil)
	}
	de.freshAfter = 0
	de.derpAddr = netip.AddrPort{}
	for _, st := range de.endpointState {
		st.lastPing = now
	}
	de.mu.Unlock()
	return c, de
}

// heartbeat runs one heartbeat now, as the current timer would.
func (de *endpoint) heartbeat() {
	de.mu.Lock()
	gen := de.heartbeatGen
	de.mu.Unlock()
	de.runHeartbeat(gen)
}

// recoveryTestDeliverPong delivers a pong from addr as the disco receive path
// does, holding the Conn lock, and reports whether it matched a sent ping.
func recoveryTestDeliverPong(de *endpoint, addr netip.AddrPort, at mono.Time) bool {
	tx := stun.NewTxID()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	de.mu.Lock()
	de.sentPing[tx] = sentPing{
		to: epAddr{ap: addr}, at: at, timer: timer, purpose: pingHeartbeat,
		suspectAfter: de.directPathSuspectAfterLocked(at),
	}
	de.mu.Unlock()
	de.c.mu.Lock()
	defer de.c.mu.Unlock()
	pong := &disco.Pong{TxID: tx, Src: addr}
	return de.handlePongConnLocked(pong, &discoInfo{discoKey: recoveryTestDisco}, epAddr{ap: addr})
}

func recoveryTestPong(t *testing.T, de *endpoint, addr netip.AddrPort, at mono.Time) {
	t.Helper()
	if !recoveryTestDeliverPong(de, addr, at) {
		t.Fatal("pong did not match its sent ping")
	}
	synctest.Wait()
}

func recoveryTestReSTUN(c *Conn) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wantEndpointsUpdate
}

// recoveryTestDataBatch is one data packet behind the Geneve header space.
func recoveryTestDataBatch() [][]byte {
	return [][]byte{make([]byte, packet.GeneveFixedHeaderLength+4)}
}

// recoveryTestCheckRevalidated checks that a rebind revalidated the path: the
// best address stays, its trust and silence window end now, an episode starts
// now, and the old best and the new address each got one discovery ping.
func recoveryTestCheckRevalidated(
	t *testing.T, de *endpoint, oldBest addrQuality, newAddr netip.AddrPort, now mono.Time,
) {
	t.Helper()
	if de.bestAddr != oldBest || de.trustBestAddrUntil != now || de.freshAfter != now || de.liveUntil != 0 {
		t.Errorf("revalidate: best=%v trust=%v freshAfter=%v liveUntil=%v; want %v, %v, %v, 0",
			de.bestAddr, de.trustBestAddrUntil, de.freshAfter, de.liveUntil, oldBest, now, now)
	}
	recoveryTestCheckPinged(t, de, oldBest.ap, newAddr, now)
}

// recoveryTestCheckUndisturbed checks that a new endpoint left the path as it
// was (best address, trust, silence window and episode) and that the old best and
// the new address each got one discovery ping.
func recoveryTestCheckUndisturbed(
	t *testing.T, de *endpoint, was recoveryTestPath, newAddr netip.AddrPort, now mono.Time,
) {
	t.Helper()
	if de.bestAddr != was.best || de.trustBestAddrUntil != was.trust || de.liveUntil != was.live || de.freshAfter != 0 {
		t.Errorf("new endpoint: best=%v trust=%v liveUntil=%v freshAfter=%v; want %v, %v, %v, 0",
			de.bestAddr, de.trustBestAddrUntil, de.liveUntil, de.freshAfter, was.best, was.trust, was.live)
	}
	recoveryTestCheckPinged(t, de, was.best.ap, newAddr, now)
}

// recoveryTestPath is the path state a new endpoint must leave alone.
type recoveryTestPath struct {
	best        addrQuality
	trust, live mono.Time
}

// recoveryTestCheckPinged checks that each of the addresses got one discovery
// ping at now.
func recoveryTestCheckPinged(t *testing.T, de *endpoint, oldBest, newAddr netip.AddrPort, now mono.Time) {
	t.Helper()
	for _, addr := range []netip.AddrPort{oldBest, newAddr} {
		count := 0
		for _, sp := range de.sentPing {
			if sp.to.ap == addr && sp.at == now && sp.purpose == pingDiscovery {
				count++
			}
		}
		if de.endpointState[addr].lastPing != now || count != 1 {
			t.Errorf("target %v: lastPing=%v pings=%d, want %v and 1",
				addr, de.endpointState[addr].lastPing, count, now)
		}
	}
}

// recoveryTestTrustedPong delivers a pong from addr while the path is trusted:
// from the best address (a renewal) or from another address (a switch to a
// better path). A renewal says nothing new. A switch moves the status address,
// so the callback must run, with that address and the pong's key.
func recoveryTestTrustedPong(t *testing.T, de *endpoint, validated chan validatedPath, addr netip.AddrPort) {
	t.Helper()
	now := mono.Now()
	better := addr != de.bestAddr.ap
	wantCallbacks := 0
	if better {
		wantCallbacks = 1
		de.endpointState[addr] = &endpointState{}
	}
	recoveryTestPong(t, de, addr, now.Add(-time.Millisecond))
	if len(validated) != wantCallbacks || de.bestAddr.ap != addr || de.bestAddrAt != now {
		t.Errorf("trusted pong: callbacks=%d, want %d; best=%v bestAddrAt=%v",
			len(validated), wantCallbacks, de.bestAddr, de.bestAddrAt)
	}
	if !better {
		return
	}
	// The hook is synchronous, so a callback is already queued; never block on
	// one that did not come.
	select {
	case got := <-validated:
		if want := (validatedPath{de.publicKey, addr, recoveryTestDisco}); got != want {
			t.Errorf("validated=%+v, want %+v", got, want)
		}
	default:
		t.Error("validated callback missing for the switch to a better path")
	}
}

// recoveryTestOmittedBestRetry checks that, with the option on, an episode retry
// keeps and pings a best address that only a CallMeMaybe named and then omitted,
// that upstream's ping timeout then clears it, and that the next prune drops it.
// A rebind opens the episode.
func recoveryTestOmittedBestRetry(t *testing.T, de *endpoint, best addrQuality, now mono.Time) {
	t.Helper()
	de.noteConnectivityChange()
	de.mu.Lock()
	de.lastSendData, de.lastSendExt = now, now
	de.mu.Unlock()
	de.heartbeat()
	// The next probe comes one jittered idle interval later.
	nextProbe := directPathIdleInterval * 6 / 5
	time.Sleep(nextProbe)
	synctest.Wait()
	de.mu.Lock()
	st := de.endpointState[best.ap]
	retained := st != nil && st.lastPing.After(now) && de.bestAddr == best
	de.mu.Unlock()
	if !retained {
		t.Fatal("episode retry did not retain and ping the omitted best")
	}
	time.Sleep(pingTimeoutDuration - nextProbe)
	synctest.Wait()
	de.mu.Lock()
	cleared := !de.bestAddr.ap.IsValid()
	de.mu.Unlock()
	if !cleared {
		t.Fatal("upstream ping timeout retained the untrusted best")
	}
	de.mu.Lock()
	de.sendDiscoPingsLocked(mono.Now(), false)
	pruned := de.endpointState[best.ap] == nil
	de.mu.Unlock()
	if !pruned {
		t.Error("next prune kept the cleared best's entry")
	}
}

func TestDirectPathRecoveryNewEndpoint(t *testing.T) {
	recoveryTestTimeouts(t)
	newAddr := netip.MustParseAddrPort("192.0.2.2:5678")
	for _, source := range []string{"netmap", "callmemaybe", "ping", "rebind"} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/enabled=%t", source, enabled), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					recoveryTestClock()
					_, de, validated := recoveryTestEndpoint(t, enabled)
					oldBest, oldTrust, oldLive := de.bestAddr, de.trustBestAddrUntil, de.liveUntil
					now := mono.Now()
					switch source {
					case "netmap":
						de.mu.Lock()
						de.setEndpointsLocked(views.SliceOf([]netip.AddrPort{oldBest.ap, newAddr}))
						de.mu.Unlock()
					case "callmemaybe":
						de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{oldBest.ap, newAddr}})
					case "ping":
						de.addCandidateEndpoint(newAddr, stun.NewTxID())
					case "rebind":
						de.mu.Lock()
						pongs := []pongReply{{latency: time.Second}}
						de.endpointState[newAddr] = &endpointState{lastPing: now, recentPongs: pongs}
						de.mu.Unlock()
						de.noteConnectivityChange()
					default:
						t.Fatalf("unknown source %q", source)
					}
					synctest.Wait()
					switch {
					case enabled && source == "rebind":
						recoveryTestCheckRevalidated(t, de, oldBest, newAddr, now)
						if len(de.endpointState[newAddr].recentPongs) != 0 {
							t.Error("rebind retained derived candidate state")
						}
					case enabled:
						// A new endpoint says nothing against the path in use.
						recoveryTestCheckUndisturbed(t, de,
							recoveryTestPath{best: oldBest, trust: oldTrust, live: oldLive}, newAddr, now)
					case source == "rebind":
						if de.bestAddr.ap.IsValid() {
							t.Errorf("upstream rebind retained bestAddr %v", de.bestAddr)
						}
					default:
						if de.trustBestAddrUntil != oldTrust || de.freshAfter != 0 {
							t.Errorf("option off changed trust=%v or freshAfter=%v",
								de.trustBestAddrUntil, de.freshAfter)
						}
					}
					if source == "rebind" {
						return
					}
					// An equal-latency pong from the new endpoint is no better than the
					// path in use, which stays trusted: nothing switches.
					time.Sleep(50 * time.Millisecond)
					recoveryTestPong(t, de, newAddr, now)
					if de.bestAddr.ap != oldBest.ap || len(validated) != 0 || de.liveUntil != oldLive {
						t.Errorf("equal-latency pong: best=%v callbacks=%d liveUntil=%v, want %v, 0, %v",
							de.bestAddr.ap, len(validated), de.liveUntil, oldBest.ap, oldLive)
					}
				})
			})
		}
	}
	t.Run("reordered-list", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, validated := recoveryTestEndpoint(t, true)
			de.endpointState[newAddr] = &endpointState{index: 1}
			best, trust := de.bestAddr, de.trustBestAddrUntil
			de.mu.Lock()
			de.setEndpointsLocked(views.SliceOf([]netip.AddrPort{newAddr, best.ap}))
			de.mu.Unlock()
			synctest.Wait()
			if de.bestAddr != best || de.trustBestAddrUntil != trust || de.freshAfter != 0 ||
				len(de.sentPing) != 0 || len(validated) != 0 {
				t.Error("reordering the same network-map endpoints changed path state")
			}
		})
	})
	// A rebind opens a recovery episode: every ping sent before it is stale.
	rows := []string{
		"trust-already-expired", "stale-better-path-after-validation", "stale-current-path",
		"new-endpoint-inside-an-episode", "renewal-while-trusted", "better-path-while-trusted",
	}
	for _, row := range rows {
		t.Run(row, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, validated := recoveryTestEndpoint(t, true)
				now := mono.Now()
				oldAddr := de.bestAddr.ap
				staleAt := now.Add(-time.Millisecond)
				if row == "renewal-while-trusted" || row == "better-path-while-trusted" {
					addr := oldAddr
					if row == "better-path-while-trusted" {
						addr = newAddr
					}
					recoveryTestTrustedPong(t, de, validated, addr)
					return
				}
				if row == "trust-already-expired" {
					de.trustBestAddrUntil = now.Add(-time.Second)
				}
				logs := make(chan string, 16)
				if row == "new-endpoint-inside-an-episode" {
					de.c.logf = func(format string, args ...any) { logs <- fmt.Sprintf(format, args...) }
				}
				de.endpointState[newAddr] = &endpointState{index: 1}
				de.noteConnectivityChange()
				synctest.Wait()
				if row == "new-endpoint-inside-an-episode" {
					time.Sleep(time.Millisecond)
					de.addCandidateEndpoint(newAddr, stun.NewTxID())
					de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.3:9"), stun.NewTxID())
					synctest.Wait()
					if de.freshAfter != now || de.trustBestAddrUntil != now || de.liveUntil != 0 {
						t.Errorf("new endpoints inside an episode: freshAfter=%v trust=%v liveUntil=%v, want %v, %v, 0",
							de.freshAfter, de.trustBestAddrUntil, de.liveUntil, now, now)
					}
					var episodes []string
					for len(logs) > 0 {
						if line := <-logs; strings.Contains(line, " revalidate (") {
							episodes = append(episodes, line)
						}
					}
					wantLog := fmt.Sprintf("magicsock: disco: node %v revalidate (rebind)", de.publicKey.ShortString())
					if len(episodes) != 1 || episodes[0] != wantLog {
						t.Errorf("episode logs=%q, want one %q", episodes, wantLog)
					}
					return
				}
				if row == "stale-better-path-after-validation" {
					time.Sleep(50 * time.Millisecond)
					recoveryTestPong(t, de, newAddr, now)
					// A loopback candidate wins betterAddr even with a slightly older ping.
					oldAddr = netip.MustParseAddrPort("127.0.0.1:9")
					de.endpointState[oldAddr] = &endpointState{}
					if !betterAddr(addrQuality{ap: oldAddr, latency: mono.Now().Sub(staleAt)}, de.bestAddr) {
						t.Fatal("fixture's stale pong would not win betterAddr")
					}
				}
				best, bestAt, trust, callbacks := de.bestAddr, de.bestAddrAt, de.trustBestAddrUntil, len(validated)
				recoveryTestPong(t, de, oldAddr, staleAt)
				if de.bestAddr != best || de.bestAddrAt != bestAt || de.trustBestAddrUntil != trust ||
					len(validated) != callbacks {
					t.Errorf("stale pong changed best=%v bestAt=%v trust=%v callbacks=%d",
						de.bestAddr, de.bestAddrAt, de.trustBestAddrUntil, len(validated))
				}
				if len(de.endpointState[oldAddr].recentPongs) != 1 {
					t.Error("stale pong was not recorded in endpoint history")
				}
				if de.freshAfter != now {
					t.Errorf("episode boundary=%v, want %v", de.freshAfter, now)
				}
			})
		})
	}
	for _, source := range []string{"netmap", "callmemaybe-only"} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("callmemaybe-omits-%s-best/enabled=%t", source, enabled), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					recoveryTestClock()
					_, de, _ := recoveryTestEndpoint(t, enabled)
					best, trust := de.bestAddr, de.trustBestAddrUntil
					de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{best.ap}})
					synctest.Wait()
					if source == "callmemaybe-only" {
						de.mu.Lock()
						de.setEndpointsLocked(views.SliceOf([]netip.AddrPort{}))
						de.mu.Unlock()
						if de.bestAddr != best || de.endpointState[best.ap] == nil {
							t.Fatal("setup did not retain the CallMeMaybe-only best")
						}
					}
					time.Sleep(time.Millisecond)
					now := mono.Now()
					de.handleCallMeMaybe(&disco.CallMeMaybe{})
					synctest.Wait()
					st, exists := de.endpointState[best.ap]
					switch {
					case enabled:
						if de.bestAddr != best || de.trustBestAddrUntil != trust || !exists {
							t.Fatalf("omission: best=%v trust=%v entry=%t, want %v, %v, true",
								de.bestAddr, de.trustBestAddrUntil, exists, best, trust)
						}
						_, marked := de.isCallMeMaybeEP[best.ap]
						if marked || !st.callMeMaybeTime.IsZero() || st.lastPing != now {
							t.Errorf("kept entry: map mark=%t callMeMaybeTime=%v lastPing=%v, want false, zero, %v",
								marked, st.callMeMaybeTime, st.lastPing, now)
						}
						if source == "callmemaybe-only" {
							recoveryTestOmittedBestRetry(t, de, best, now)
						}
					default:
						if exists || de.bestAddr.ap.IsValid() {
							t.Errorf("option off: entry=%t best=%v, want deleted and cleared", exists, de.bestAddr)
						}
					}
				})
			})
		}
	}
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("netmap-removes-best/enabled=%t", enabled), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, enabled)
				best := de.bestAddr
				de.mu.Lock()
				de.setEndpointsLocked(views.SliceOf([]netip.AddrPort{}))
				_, exists := de.endpointState[best.ap]
				got := de.bestAddr
				de.mu.Unlock()
				if enabled && (got != best || !exists) {
					t.Errorf("option on: best=%v entry=%t, want %v retained", got, exists, best)
				}
				if !enabled && (exists || got.ap.IsValid()) {
					t.Errorf("option off: best=%v entry=%t, want deleted and cleared", got, exists)
				}
			})
		})
	}
}

// recoveryTestCurAddr returns the CurAddr that the status reports for de, as
// UpdateStatus fills it, with a DERP home as every real peer has. The home is
// set only for the read, so the pings that the test provokes go to UDP only.
func recoveryTestCurAddr(de *endpoint) string {
	de.c.mu.Lock()
	defer de.c.mu.Unlock()
	de.mu.Lock()
	de.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
	de.lastSendExt = mono.Now()
	de.mu.Unlock()
	defer func() {
		de.mu.Lock()
		de.derpAddr = netip.AddrPort{}
		de.mu.Unlock()
	}()
	var ps ipnstate.PeerStatus
	de.populatePeerStatus(&ps)
	return ps.CurAddr
}

func TestDirectPathRecoveryStatusKeepsTheTrustedPath(t *testing.T) {
	recoveryTestTimeouts(t)
	newAddr := netip.MustParseAddrPort("192.0.2.2:5678")
	addNewEndpoint := func(de *endpoint, source string) {
		switch source {
		case "netmap":
			de.mu.Lock()
			de.setEndpointsLocked(views.SliceOf([]netip.AddrPort{de.bestAddr.ap, newAddr}))
			de.mu.Unlock()
		case "callmemaybe":
			de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{de.bestAddr.ap, newAddr}})
		case "ping":
			de.addCandidateEndpoint(newAddr, stun.NewTxID())
		default:
			panic("unknown source " + source)
		}
		synctest.Wait()
	}
	bestRetained := func(de *endpoint, best string) bool {
		de.mu.Lock()
		defer de.mu.Unlock()
		return de.bestAddr.ap.String() == best
	}
	// A new endpoint leaves the status where it was: the path in use shows until
	// its silence window ends, and then it is gone though bestAddr stays for the
	// recovery that follows.
	for _, source := range []string{"netmap", "callmemaybe", "ping"} {
		t.Run(source+"/shows-until-the-window-ends", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, true)
				best, deadline := de.bestAddr.ap.String(), de.liveUntil
				addNewEndpoint(de, source)
				if got := recoveryTestCurAddr(de); got != best {
					t.Errorf("right after the new endpoint: CurAddr=%q, want %q", got, best)
				}
				time.Sleep(deadline.Sub(mono.Now()) - time.Nanosecond)
				synctest.Wait()
				if got := recoveryTestCurAddr(de); got != best {
					t.Errorf("1ns before the window ends: CurAddr=%q, want %q", got, best)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if got, retained := recoveryTestCurAddr(de), bestRetained(de, best); got != "" || !retained {
					t.Errorf("when the window ends: CurAddr=%q, best retained=%t, want empty and true", got, retained)
				}
			})
		})
	}
	t.Run("trust-bound-ends-first", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			best := de.bestAddr.ap.String()
			trustEnd := mono.Now().Add(time.Second)
			de.mu.Lock()
			de.trustBestAddrUntil = trustEnd
			de.mu.Unlock()
			addNewEndpoint(de, "netmap")
			time.Sleep(trustEnd.Sub(mono.Now()) - time.Nanosecond)
			synctest.Wait()
			if got := recoveryTestCurAddr(de); got != best {
				t.Errorf("1ns before the trust bound: CurAddr=%q, want %q", got, best)
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			if got, retained := recoveryTestCurAddr(de), bestRetained(de, best); got != "" || !retained {
				t.Errorf("at the trust bound: CurAddr=%q, best retained=%t, want empty and true", got, retained)
			}
		})
	})
	t.Run("already-untrusted", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			de.mu.Lock()
			de.trustBestAddrUntil = mono.Now().Add(-time.Second)
			de.mu.Unlock()
			addNewEndpoint(de, "netmap")
			if got := recoveryTestCurAddr(de); got != "" {
				t.Errorf("untrusted path: CurAddr=%q, want empty", got)
			}
		})
	})
	t.Run("disco-change-ends-it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			best := de.bestAddr.ap.String()
			addNewEndpoint(de, "netmap")
			if got := recoveryTestCurAddr(de); got != best {
				t.Fatalf("before the disco change: CurAddr=%q, want %q", got, best)
			}
			de.mu.Lock()
			de.changedActiveDiscoLocked()
			de.mu.Unlock()
			if got, retained := recoveryTestCurAddr(de), bestRetained(de, best); got != "" || !retained {
				t.Errorf("after the disco change: CurAddr=%q, best retained=%t, want empty and true", got, retained)
			}
		})
	})
	t.Run("ping-timeout-clears-a-dead-path", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			addNewEndpoint(de, "netmap")
			time.Sleep(pingTimeoutDuration)
			synctest.Wait()
			de.mu.Lock()
			cleared := !de.bestAddr.ap.IsValid()
			de.mu.Unlock()
			if got := recoveryTestCurAddr(de); got != "" || !cleared {
				t.Errorf("after the pings timed out: CurAddr=%q, best cleared=%t, want empty and true", got, cleared)
			}
		})
	})
	t.Run("rebind-ends-it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			best := de.bestAddr.ap.String()
			addNewEndpoint(de, "netmap")
			de.noteConnectivityChange()
			synctest.Wait()
			if got, retained := recoveryTestCurAddr(de), bestRetained(de, best); got != "" || !retained {
				t.Errorf("after a rebind: CurAddr=%q, best retained=%t, want empty and true", got, retained)
			}
		})
	})
	t.Run("pong-from-the-new-endpoint-keeps-the-path", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			best := de.bestAddr.ap.String()
			now := mono.Now()
			addNewEndpoint(de, "netmap")
			time.Sleep(50 * time.Millisecond)
			recoveryTestPong(t, de, newAddr, now)
			if got := recoveryTestCurAddr(de); got != best {
				t.Errorf("after an equal-latency pong from the new endpoint: CurAddr=%q, want %q", got, best)
			}
		})
	})
}

func TestDirectPathRecoveryAnnouncesEndpoints(t *testing.T) {
	for _, row := range []string{"changed", "unchanged", "option-off", "no-recipients"} {
		t.Run(row, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c := newPacketListenerTestConn(t, Options{DirectPathRecovery: row != "option-off"})
				writes := captureDERPDataWrites(c)
				var logs []string
				c.logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
				peers := make(map[key.NodePublic]key.DiscoPrivate)
				want := make(map[key.NodePublic]bool)
				for i, kind := range []string{"data-active", "idle", "new-episode", "old-episode", "no-derp"} {
					dk := key.NewDisco()
					node := (&tailcfg.Node{
						ID:       tailcfg.NodeID(i + 1),
						Key:      key.NewNode().Public(),
						DiscoKey: dk.Public(),
						HomeDERP: 1,
					}).View()
					c.mu.Lock()
					c.upsertPeerLocked(node, debugFlags{}, 1)
					de, _ := c.peerMap.endpointForNodeKey(node.Key())
					c.mu.Unlock()
					de.mu.Lock()
					switch kind {
					case "data-active", "no-derp":
						de.lastSendData = mono.Now()
					case "new-episode":
						de.freshAfter = mono.Now().Add(-time.Second)
					case "old-episode":
						de.freshAfter = mono.Now().Add(-5 * time.Second)
					default: // "idle" keeps the fixture's state
					}
					if kind == "no-derp" || row == "no-recipients" {
						de.derpAddr = netip.AddrPort{}
					}
					de.mu.Unlock()
					peers[node.Key()] = dk
					if row == "changed" && (kind == "data-active" || kind == "new-episode") {
						want[node.Key()] = true
					}
				}
				endpoints := orderedTestEndpoints(3)
				c.epFunc = func(got []tailcfg.Endpoint) {
					if !slices.Equal(got, endpoints) {
						t.Errorf("endpoint callback = %v, want %v", got, endpoints)
					}
				}
				if row == "unchanged" {
					c.setEndpoints(endpoints)
				}
				c.setEndpointsAndNotify(endpoints)
				synctest.Wait()
				got := make(map[key.NodePublic]int)
				for len(writes) > 0 {
					wr := <-writes
					got[wr.pubKey]++
					shared := peers[wr.pubKey].Shared(c.discoAtomic.Public())
					plain, ok := shared.Open(wr.b[len(disco.Magic)+32:])
					if !ok {
						t.Fatal("cannot open announcement")
					}
					msg, err := disco.Parse(plain)
					if err != nil {
						t.Fatal(err)
					}
					cmm, ok := msg.(*disco.CallMeMaybe)
					if !ok {
						t.Fatalf("announcement=%T, want CallMeMaybe", msg)
					}
					if !slices.Equal(cmm.MyNumber, epFromTyped(endpoints)) {
						t.Errorf("announced endpoints=%v, want %v", cmm.MyNumber, epFromTyped(endpoints))
					}
				}
				if len(got) != len(want) {
					t.Errorf("announcement recipients=%v, want %v", got, want)
				}
				for peer := range want {
					if got[peer] != 1 {
						t.Errorf("announcements to %v = %d, want 1", peer, got[peer])
					}
				}
				wantLog := ""
				if row == "changed" || row == "no-recipients" {
					wantLog = fmt.Sprintf("magicsock: announcing new endpoints to %d active peers", len(want))
				}
				var announcements []string
				for _, line := range logs {
					if strings.Contains(line, "announcing new endpoints") {
						announcements = append(announcements, line)
					}
				}
				announced := len(announcements) == 1 && announcements[0] == wantLog
				if wantLog != "" && !announced || wantLog == "" && len(announcements) != 0 {
					t.Errorf("announcement logs=%q, want %q", announcements, wantLog)
				}
			})
		})
	}
}

type recoveryLivenessState struct {
	bestAddr                                                addrQuality
	lastSendData, freshAfter, trustBestAddrUntil, liveUntil mono.Time
	heartBeatTimer                                          *time.Timer
	lastPing                                                map[netip.AddrPort]mono.Time
}

func recoveryTestLivenessState(de *endpoint) recoveryLivenessState {
	de.mu.Lock()
	defer de.mu.Unlock()
	state := recoveryLivenessState{
		bestAddr:           de.bestAddr,
		lastSendData:       de.lastSendData,
		freshAfter:         de.freshAfter,
		trustBestAddrUntil: de.trustBestAddrUntil,
		liveUntil:          de.liveUntil,
		heartBeatTimer:     de.heartBeatTimer,
		lastPing:           make(map[netip.AddrPort]mono.Time, len(de.endpointState)),
	}
	for addr, st := range de.endpointState {
		state.lastPing[addr] = st.lastPing
	}
	return state
}

func TestDirectPathRecoveryLiveness(t *testing.T) {
	recoveryTestTimeouts(t)
	// The window is 2.5 s of silence whatever the path's round trip: a slow path
	// is not withdrawn early, and a fast one is not kept longer.
	for _, latency := range []time.Duration{50 * time.Millisecond, 2 * time.Second, 4 * time.Second} {
		t.Run(fmt.Sprintf("data-active-latency=%v", latency), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c, de, _ := recoveryTestEndpoint(t, true)
				de.bestAddr.latency = latency
				other := netip.MustParseAddrPort("192.0.2.2:5678")
				de.endpointState[other] = &endpointState{index: 1, lastPing: mono.Now()}
				start, best := mono.Now(), de.bestAddr
				deadline := start.Add(directPathSilenceWindow)
				if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
					t.Fatal(err)
				}
				if state := recoveryTestLivenessState(de); state.lastSendData != start || state.liveUntil != deadline {
					t.Errorf("lastSendData=%v liveUntil=%v, want %v and %v",
						state.lastSendData, state.liveUntil, start, deadline)
				}
				time.Sleep(deadline.Sub(mono.Now()) - time.Nanosecond)
				synctest.Wait()
				why, state := recoveryTestReSTUN(c), recoveryTestLivenessState(de)
				if why != "" || state.freshAfter != 0 || state.liveUntil != deadline {
					t.Errorf("loss before the window ends: ReSTUN=%q freshAfter=%v liveUntil=%v",
						why, state.freshAfter, state.liveUntil)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				why, state = recoveryTestReSTUN(c), recoveryTestLivenessState(de)
				if why != "direct-path-lost" || state.freshAfter != deadline || state.trustBestAddrUntil != deadline ||
					state.bestAddr != best || !state.liveUntil.IsZero() {
					t.Errorf("at the deadline: ReSTUN=%q freshAfter=%v trust=%v best=%v liveUntil=%v",
						why, state.freshAfter, state.trustBestAddrUntil, state.bestAddr, state.liveUntil)
				}
				for addr, lastPing := range recoveryTestLivenessState(de).lastPing {
					if lastPing != deadline {
						t.Errorf("candidate %v lastPing=%v, want %v", addr, lastPing, deadline)
					}
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if state = recoveryTestLivenessState(de); state.freshAfter != deadline {
					t.Errorf("an untrusted endpoint opened a second episode at %v", state.freshAfter)
				}
			})
		})
	}
	// An idle peer's expiry publishes the clear and pings every candidate at once,
	// but asks for no new endpoints. The path is untrusted for every reader from
	// then on, so the next CLI ping reaches every candidate too.
	t.Run("idle-expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			publications := make(chan DirectPath, 16)
			c, de := recoveryTestEndpointFunc(t, true, func(_ key.NodePublic, p DirectPath) { publications <- p })
			other := netip.MustParseAddrPort("192.0.2.2:5678")
			de.endpointState[other] = &endpointState{index: 1, lastPing: mono.Now()}
			start := mono.Now()
			deadline := start.Add(directPathSilenceWindow)
			recoveryTestPong(t, de, de.bestAddr.ap, start.Add(-time.Millisecond)) // publishes the path
			de.heartbeat()
			synctest.Wait()
			time.Sleep(directPathSilenceWindow - time.Nanosecond)
			synctest.Wait()
			if state := recoveryTestLivenessState(de); state.liveUntil != deadline || state.freshAfter != 0 {
				t.Errorf("before the deadline: liveUntil=%v freshAfter=%v", state.liveUntil, state.freshAfter)
			}
			for len(publications) > 0 {
				<-publications
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			why, state := recoveryTestReSTUN(c), recoveryTestLivenessState(de)
			if why != "" || !state.liveUntil.IsZero() || state.freshAfter != deadline ||
				state.trustBestAddrUntil != deadline {
				t.Errorf("idle expiry: ReSTUN=%q liveUntil=%v freshAfter=%v trust=%v, want no ReSTUN, 0, %v, %v",
					why, state.liveUntil, state.freshAfter, state.trustBestAddrUntil, deadline, deadline)
			}
			if state.lastPing[other] != deadline || state.lastPing[state.bestAddr.ap] != deadline {
				t.Errorf("idle expiry did not ping every candidate at %v: %v", deadline, state.lastPing)
			}
			if len(publications) != 1 {
				t.Fatalf("idle expiry published %d times, want 1", len(publications))
			}
			if p := <-publications; p != (DirectPath{}) {
				t.Errorf("idle expiry published %+v, want a clear", p)
			}
			res := &ipnstate.PingResult{}
			de.discoPing(res, 0, func(*ipnstate.PingResult) {})
			synctest.Wait()
			de.mu.Lock()
			defer de.mu.Unlock()
			for _, addr := range []netip.AddrPort{state.bestAddr.ap, other} {
				n := 0
				for _, sp := range de.sentPing {
					if sp.to.ap == addr && sp.at == mono.Now() && sp.purpose == pingCLI {
						n++
					}
				}
				if n != 1 {
					t.Errorf("CLI ping after the idle expiry reached %v %d times, want 1", addr, n)
				}
			}
		})
	})
	// A peer that is idle when the window opens but active when it ends still
	// fails over at once.
	t.Run("idle-becomes-active", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			c, de, _ := recoveryTestEndpoint(t, true)
			start := mono.Now()
			deadline := start.Add(directPathSilenceWindow)
			time.Sleep(time.Second)
			de.mu.Lock()
			de.lastSendData, de.lastSendExt = mono.Now(), mono.Now()
			de.mu.Unlock()
			time.Sleep(deadline.Sub(mono.Now()))
			synctest.Wait()
			why, state := recoveryTestReSTUN(c), recoveryTestLivenessState(de)
			if why != "direct-path-lost" || state.freshAfter != deadline {
				t.Errorf("idle peer that became active: ReSTUN=%q freshAfter=%v, want direct-path-lost and %v",
					why, state.freshAfter, deadline)
			}
		})
	})
	for _, row := range []string{"idle-open-episode", "option-off", "already-untrusted"} {
		t.Run(row, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c, de, _ := recoveryTestEndpoint(t, row != "option-off")
				start := mono.Now()
				de.lastSendExt = start
				if row == "option-off" || row == "already-untrusted" {
					de.lastSendData = start
				}
				if row != "option-off" {
					// An open episode (or an untrusted path) has no silence window:
					// revalidateLocked and the clears end it.
					de.mu.Lock()
					de.stopLivenessLocked()
					de.trustBestAddrUntil = start
					if row == "idle-open-episode" {
						de.freshAfter = start
					}
					de.mu.Unlock()
				}
				de.heartbeat()
				synctest.Wait()
				fresh := recoveryTestLivenessState(de).freshAfter
				lastPing := func() mono.Time {
					state := recoveryTestLivenessState(de)
					return state.lastPing[state.bestAddr.ap]
				}
				switch row {
				case "option-off":
					time.Sleep(heartbeatInterval - time.Nanosecond)
					synctest.Wait()
					if got := lastPing(); got != start {
						t.Errorf("option-off heartbeat fired before 3s: %v", got)
					}
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					if got := lastPing(); got != mono.Now() {
						t.Errorf("option-off heartbeat did not fire at 3s: %v", got)
					}
				case "idle-open-episode":
					// No trusted path and no data: the probe repeats about 500 ms later.
					time.Sleep(directPathIdleInterval*4/5 - time.Nanosecond)
					synctest.Wait()
					if got := lastPing(); got != start {
						t.Errorf("idle probe repeated before 400ms: %v", got.Sub(start))
					}
					time.Sleep(directPathIdleInterval*2/5 + time.Nanosecond)
					synctest.Wait()
					if got := lastPing(); got == start {
						t.Error("idle probe did not repeat within 600ms")
					}
				default: // "already-untrusted"
					time.Sleep(2 * time.Second)
					synctest.Wait()
				}
				why, state := recoveryTestReSTUN(c), recoveryTestLivenessState(de)
				if why != "" || state.freshAfter != fresh || !state.liveUntil.IsZero() {
					t.Errorf("unexpected loss: ReSTUN=%q freshAfter=%v liveUntil=%v",
						why, state.freshAfter, state.liveUntil)
				}
				if row == "option-off" {
					time.Sleep(sessionActiveTimeout)
					synctest.Wait()
					if recoveryTestLivenessState(de).heartBeatTimer != nil {
						t.Error("option-off heartbeat outlived the session")
					}
				}
			})
		})
	}
	// Each accepted pong replaces the timer: the window runs 2.5 s from the
	// newest pong, whatever the pong's own round trip.
	for _, latency := range []time.Duration{350 * time.Millisecond, 1500 * time.Millisecond} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("pong-latency=%v/one-lost=%t", latency, lost), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					recoveryTestClock()
					c, de, _ := recoveryTestEndpoint(t, true)
					de.lastSendData, de.lastSendExt = mono.Now(), mono.Now()
					start := mono.Now()
					de.heartbeat()
					if lost {
						time.Sleep(500 * time.Millisecond)
					}
					at := mono.Now()
					time.Sleep(latency)
					recoveryTestPong(t, de, recoveryTestLivenessState(de).bestAddr.ap, at)
					pongAt := mono.Now()
					if state := recoveryTestLivenessState(de); state.liveUntil != pongAt.Add(directPathSilenceWindow) {
						t.Errorf("liveUntil=%v after the pong, want %v",
							state.liveUntil, pongAt.Add(directPathSilenceWindow))
					}
					// Stop automatic beats to isolate the timer the pong armed.
					recoveryTestLivenessState(de).heartBeatTimer.Stop()
					time.Sleep(start.Add(directPathSilenceWindow).Sub(mono.Now()) + time.Nanosecond)
					synctest.Wait()
					why, state := recoveryTestReSTUN(c), recoveryTestLivenessState(de)
					if why != "" || state.freshAfter != 0 {
						t.Errorf("the replaced timer fired: ReSTUN=%q freshAfter=%v", why, state.freshAfter)
					}
					newDeadline := pongAt.Add(directPathSilenceWindow)
					time.Sleep(newDeadline.Sub(mono.Now()) - time.Nanosecond)
					synctest.Wait()
					if why = recoveryTestReSTUN(c); why != "" {
						t.Errorf("loss before the renewed deadline: ReSTUN=%q", why)
					}
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					why, state = recoveryTestReSTUN(c), recoveryTestLivenessState(de)
					if why != "direct-path-lost" || state.freshAfter != newDeadline {
						t.Errorf("at the renewed deadline: ReSTUN=%q freshAfter=%v, want direct-path-lost and %v",
							why, state.freshAfter, newDeadline)
					}
				})
			})
		}
	}
	t.Run("episode-retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			other := netip.MustParseAddrPort("192.0.2.2:5678")
			de.addCandidateEndpoint(other, stun.NewTxID())
			de.noteConnectivityChange() // a rebind opens the episode
			start := mono.Now()
			de.lastSendData, de.lastSendExt = start, start
			de.heartbeat()
			beat := directPathIdleInterval * 6 / 5 // the longest jittered idle interval
			for i := range 8 {
				time.Sleep(beat)
				synctest.Wait()
				if age := mono.Now().Sub(recoveryTestLivenessState(de).lastPing[other]); age >= beat {
					t.Errorf("beat %d: candidate last pinged %v ago, want under %v", i, age, beat)
				}
			}
			time.Sleep(start.Add(pingTimeoutDuration + beat).Sub(mono.Now()))
			synctest.Wait()
			if state := recoveryTestLivenessState(de); state.bestAddr.ap.IsValid() {
				t.Errorf("ping timeout retained the untrusted dead best address %v", state.bestAddr)
			}
			recoveryTestPong(t, de, other, mono.Now().Add(-time.Millisecond))
			if got := recoveryTestLivenessState(de).bestAddr.ap; got != other {
				t.Fatalf("best=%v after its pong, want %v", got, other)
			}
			sent := mono.Now()
			if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
				t.Fatal(err)
			}
			time.Sleep(directPathActiveInterval * 6 / 5)
			synctest.Wait()
			if got := recoveryTestLivenessState(de).lastPing[other]; !got.After(sent) {
				t.Errorf("data after idle: last ping %v before the send, want one within 300ms after", sent.Sub(got))
			}
		})
	})
	for _, timerState := range []string{"absent", "armed", "stopped", "disabled"} {
		t.Run("first-data-heartbeat/"+timerState, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, true)
				start := mono.Now()
				de.lastSendData = start.Add(-5 * time.Second)
				switch timerState {
				case "armed", "stopped":
					de.heartBeatTimer = time.AfterFunc(heartbeatInterval, de.heartbeat)
					if timerState == "stopped" {
						recoveryTestLivenessState(de).heartBeatTimer.Stop()
					}
				case "disabled":
					de.heartbeatDisabled = true
				default: // "absent" leaves no timer
				}
				if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
					t.Fatal(err)
				}
				time.Sleep(directPathActiveInterval * 6 / 5)
				synctest.Wait()
				state := recoveryTestLivenessState(de)
				got := state.lastPing[state.bestAddr.ap]
				if timerState == "disabled" {
					if got != start {
						t.Errorf("heartbeats disabled: pinged %v after the send, want no ping", got.Sub(start))
					}
				} else if !got.After(start) {
					t.Error("no ping within 300ms of the first data send")
				}
			})
		})
	}
	for _, reset := range []string{"resetLocked", "stopAndReset"} {
		t.Run("liveness-timer/"+reset, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c, de, _ := recoveryTestEndpoint(t, true)
				de.lastSendData = mono.Now()
				de.mu.Lock()
				timer := de.livenessTimer
				de.mu.Unlock()
				if timer == nil {
					t.Fatal("a trusted direct path has no silence timer")
				}
				if reset == "resetLocked" {
					de.mu.Lock()
					de.resetLocked()
					de.mu.Unlock()
				} else {
					de.stopAndReset()
				}
				if timer.Stop() {
					t.Error("reset left the silence timer running")
				}
				time.Sleep(directPathSilenceWindow + time.Second)
				synctest.Wait()
				if why := recoveryTestReSTUN(c); why != "" {
					t.Errorf("reset caused a stale ReSTUN request: %q", why)
				}
			})
		})
	}
}

// recoveryTestInject records a ping that was sent to a peer, as startDiscoPingLocked
// does, and returns its transaction ID. Its timeout never fires.
func recoveryTestInject(de *endpoint, sp sentPing) stun.TxID {
	tx := stun.NewTxID()
	sp.timer = time.NewTimer(time.Hour)
	sp.timer.Stop()
	de.mu.Lock()
	sp.suspectAfter = de.directPathSuspectAfterLocked(sp.at)
	de.sentPing[tx] = sp
	de.mu.Unlock()
	return tx
}

// recoveryTestDeliver delivers the pong for tx from src, holding the Conn lock as
// the disco receive path does, and reports whether it matched a sent ping.
func recoveryTestDeliver(de *endpoint, tx stun.TxID, src netip.AddrPort, dk key.DiscoPublic) bool {
	de.c.mu.Lock()
	defer de.c.mu.Unlock()
	return de.handlePongConnLocked(&disco.Pong{TxID: tx, Src: src}, &discoInfo{discoKey: dk}, epAddr{ap: src})
}

func TestDirectPathRecoverySilenceWindow(t *testing.T) {
	recoveryTestTimeouts(t)
	newAddr := netip.MustParseAddrPort("192.0.2.2:5678")
	// A direct path stays trusted for 2.5 s of silence, however slow its replies.
	t.Run("silence-inside-the-window-stays-live", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			c, de, _ := recoveryTestEndpoint(t, true)
			start, best := mono.Now(), de.bestAddr
			deadline := de.liveUntil
			if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
				t.Fatal(err)
			}
			for _, silence := range []time.Duration{
				1310 * time.Millisecond, directPathSilenceWindow - time.Nanosecond,
			} {
				time.Sleep(start.Add(silence).Sub(mono.Now()))
				synctest.Wait()
				de.mu.Lock()
				trusted := de.directTrustedLocked(mono.Now())
				got, live := de.bestAddr, de.liveUntil
				de.mu.Unlock()
				if why := recoveryTestReSTUN(c); why != "" || !trusted || got != best || live != deadline {
					t.Errorf("%v of silence: ReSTUN=%q trusted=%t best=%v liveUntil=%v, want no ReSTUN, true, %v, %v",
						silence, why, trusted, got, live, best, deadline)
				}
			}
		})
	})
	// The window ends at liveUntil itself: at that instant every reader sees an
	// untrusted path, one nanosecond earlier a trusted one.
	t.Run("deadline-is-exclusive", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, _ := recoveryTestEndpoint(t, true)
			de.mu.Lock()
			defer de.mu.Unlock()
			deadline := de.liveUntil
			for _, row := range []struct {
				at      mono.Time
				trusted bool
			}{{deadline.Add(-time.Nanosecond), true}, {deadline, false}, {deadline.Add(time.Nanosecond), false}} {
				if got := de.bestAddrTrustedLocked(row.at); got != row.trusted {
					t.Errorf("bestAddrTrustedLocked(liveUntil%+d)=%t, want %t", row.at.Sub(deadline), got, row.trusted)
				}
				if got := de.directTrustedLocked(row.at); got != row.trusted {
					t.Errorf("directTrustedLocked(liveUntil%+d)=%t, want %t", row.at.Sub(deadline), got, row.trusted)
				}
			}
		})
	})
	// onSilenceExpiry can run long after the deadline: the trust bound it stores is
	// still the deadline, not the time it ran, so the stored minimum holds.
	t.Run("late-expiry-stores-the-deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			c, de, _ := recoveryTestEndpoint(t, true)
			best, deadline := de.bestAddr, de.liveUntil
			de.mu.Lock()
			de.livenessTimer.Stop()
			de.lastSendData = mono.Now()
			de.mu.Unlock()
			time.Sleep(directPathSilenceWindow + 100*time.Millisecond)
			de.onSilenceExpiry(best.epAddr, deadline)
			synctest.Wait()
			state := recoveryTestLivenessState(de)
			if state.trustBestAddrUntil != deadline || state.freshAfter != deadline || !state.liveUntil.IsZero() {
				t.Errorf("late expiry: trust=%v freshAfter=%v liveUntil=%v, want %v, %v, 0",
					state.trustBestAddrUntil, state.freshAfter, state.liveUntil, deadline, deadline)
			}
			if why := recoveryTestReSTUN(c); why != "direct-path-lost" {
				t.Errorf("late expiry of a peer with data: ReSTUN=%q, want direct-path-lost", why)
			}
		})
	})
	// A path whose replies take 4 s keeps working through a new peer endpoint:
	// the replies to pings sent before it are still accepted, and no reply is
	// lost to a revalidation.
	t.Run("new-endpoint-on-a-4s-round-trip-path", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			time.Sleep(time.Minute)
			c, de, validated := recoveryTestEndpoint(t, true)
			best := de.bestAddr
			for i := 1; i <= 4; i++ {
				time.Sleep(time.Second)
				if i == 2 {
					de.mu.Lock()
					de.setEndpointsLocked(views.SliceOf([]netip.AddrPort{best.ap, newAddr}))
					de.mu.Unlock()
					synctest.Wait()
				}
				recoveryTestPong(t, de, best.ap, mono.Now().Add(-4*time.Second))
				if want := mono.Now().Add(directPathSilenceWindow); de.liveUntil != want || de.freshAfter != 0 ||
					de.bestAddr.epAddr != best.epAddr || len(validated) != 0 {
					t.Errorf("reply %d: liveUntil=%v freshAfter=%v best=%v callbacks=%d, want %v, 0, %v, 0",
						i, de.liveUntil, de.freshAfter, de.bestAddr, len(validated), want, best)
				}
			}
			if why := recoveryTestReSTUN(c); why != "" {
				t.Errorf("ReSTUN=%q, want none", why)
			}
		})
	})
	// onSilenceExpiry can run after the deadline (its timer is slow, or another
	// mutator holds the lock). Every reader still sees the window as over, and a
	// ping timeout that gets in first leaves the expiry its work.
	for _, row := range []string{
		"pre-deadline-pong-rejected", "post-deadline-pong-accepted", "bad-endpoint-cutoff-survives",
		"ping-timeout-first",
	} {
		t.Run("delayed-expiry/"+row, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c, de, validated := recoveryTestEndpoint(t, true)
				best, deadline := de.bestAddr, de.liveUntil
				de.mu.Lock()
				de.livenessTimer.Stop()
				de.mu.Unlock()
				time.Sleep(directPathSilenceWindow + 100*time.Millisecond)
				synctest.Wait()
				wantReSTUN := ""
				switch row {
				case "ping-timeout-first":
					de.mu.Lock()
					de.lastSendData = mono.Now()
					de.mu.Unlock()
					sent := mono.Now().Add(-100 * time.Millisecond)
					tx := recoveryTestInject(de, sentPing{to: best.epAddr, at: sent, purpose: pingHeartbeat})
					de.discoPingTimeout(tx)
					de.onSilenceExpiry(best.epAddr, deadline)
					synctest.Wait()
					wantReSTUN = "direct-path-lost"
				case "post-deadline-pong-accepted":
					recoveryTestPong(t, de, best.ap, deadline.Add(10*time.Millisecond))
					if want := mono.Now().Add(directPathSilenceWindow); de.liveUntil != want || len(validated) != 1 {
						t.Errorf("a reply to a ping sent after the deadline: liveUntil=%v callbacks=%d, want %v and 1",
							de.liveUntil, len(validated), want)
					}
				default:
					at := deadline.Add(-time.Millisecond) // sent before the window ended
					if row == "bad-endpoint-cutoff-survives" {
						de.noteBadEndpoint(best.epAddr)
					}
					bestAt := de.bestAddrAt
					recoveryTestPong(t, de, best.ap, at)
					if row == "pre-deadline-pong-rejected" &&
						(de.bestAddr != best || de.liveUntil != deadline || de.bestAddrAt != bestAt) {
						t.Errorf("a reply to a ping sent before the deadline renewed the path: "+
							"best=%v liveUntil=%v bestAddrAt=%v", de.bestAddr, de.liveUntil, de.bestAddrAt)
					}
					if row == "bad-endpoint-cutoff-survives" && de.bestAddr.ap.IsValid() {
						t.Errorf("a reply to a ping sent before the deadline revived the cleared best %v", de.bestAddr)
					}
					if de.freshAfter != 0 && de.freshAfter != deadline || len(validated) != 0 {
						t.Errorf("freshAfter=%v callbacks=%d, want 0 or %v and 0",
							de.freshAfter, len(validated), deadline)
					}
				}
				if why := recoveryTestReSTUN(c); why != wantReSTUN {
					t.Errorf("ReSTUN=%q, want %q", why, wantReSTUN)
				}
			})
		})
	}
}

// A better candidate takes over on its first pong; any other candidate takes
// over from a trusted path only once that path has gone silent.
func TestDirectPathRecoveryCandidateSwitch(t *testing.T) {
	recoveryTestTimeouts(t)
	loopback := netip.MustParseAddrPort("127.0.0.1:9") // betterAddr prefers it at equal latency
	other := netip.MustParseAddrPort("192.0.2.2:5678")
	t.Run("better-switches-on-its-first-pong", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			_, de, validated := recoveryTestEndpoint(t, true)
			now := mono.Now()
			de.endpointState[loopback] = &endpointState{index: 1}
			time.Sleep(50 * time.Millisecond)
			recoveryTestPong(t, de, loopback, now)
			if de.bestAddr.ap != loopback || len(validated) != 1 {
				t.Errorf("best=%v callbacks=%d, want %v and 1", de.bestAddr.ap, len(validated), loopback)
			}
		})
	})
	t.Run("other-switches-after-the-silence", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			c, de, validated := recoveryTestEndpoint(t, true)
			best, deadline := de.bestAddr.ap, de.liveUntil
			de.endpointState[other] = &endpointState{index: 1}
			start := mono.Now()
			time.Sleep(50 * time.Millisecond)
			recoveryTestPong(t, de, other, start)
			// Read under de.mu: the silence timer fires below and writes liveUntil.
			de.mu.Lock()
			gotBest, gotLive := de.bestAddr.ap, de.liveUntil
			de.mu.Unlock()
			if gotBest != best || len(validated) != 0 || gotLive != deadline {
				t.Fatalf("equal-latency pong while trusted: best=%v callbacks=%d liveUntil=%v, want %v, 0, %v",
					gotBest, len(validated), gotLive, best, deadline)
			}
			time.Sleep(deadline.Sub(mono.Now()))
			synctest.Wait()
			at := mono.Now() // the first ping sent after the silence ended
			time.Sleep(50 * time.Millisecond)
			recoveryTestPong(t, de, other, at)
			if de.bestAddr.ap != other || len(validated) != 1 {
				t.Errorf("after the silence: best=%v callbacks=%d, want %v and 1",
					de.bestAddr.ap, len(validated), other)
			}
			if why := recoveryTestReSTUN(c); why != "" {
				t.Errorf("an idle peer's expiry asked for new endpoints: %q", why)
			}
		})
	})
	// A path without data is silent once it has had no answer for 750 ms. With no
	// DirectPathProgress set, another address then takes over, still inside the
	// 2.5 s window, if it answers a ping sent from then on and the path has not
	// answered since. A reply to an earlier ping does not move the path to an
	// address that is not better, however late it comes: a path behind a deep
	// queue may be answered that late too.
	silence := directPathIdleInterval + directPathActiveInterval
	for _, row := range []struct {
		name           string
		sent, answered time.Duration // after the path's last answer
		takes          bool
	}{
		{"other-takes-over-a-silent-path", silence, silence + 50*time.Millisecond, true},
		{"reply-to-a-ping-sent-before-the-silence", silence - time.Millisecond, 2 * time.Second, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, validated := recoveryTestEndpoint(t, true)
				best, start := de.bestAddr.ap, mono.Now()
				de.endpointState[other] = &endpointState{index: 1}
				time.Sleep(row.answered)
				recoveryTestPong(t, de, other, start.Add(row.sent))
				want, callbacks := best, 0
				if row.takes {
					want, callbacks = other, 1
				}
				if de.bestAddr.ap != want || len(validated) != callbacks {
					t.Errorf("ping sent %v after the last answer, then its reply: best=%v callbacks=%d, want %v and %d",
						row.sent, de.bestAddr.ap, len(validated), want, callbacks)
				}
			})
		})
	}
	// The threshold is the one that held when the ping left, whether data starts
	// or stops while the ping is out. The reply comes 650 ms after the path's last
	// answer: past the threshold with data, short of the one without.
	for _, row := range []struct {
		name   string
		active bool // when the ping leaves, and not when its reply comes
	}{
		{"data-starting-while-a-ping-is-out-keeps-the-path", false},
		{"data-stopping-while-a-ping-is-out-still-takes-over", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, validated := recoveryTestEndpoint(t, true)
				best := de.bestAddr.ap
				time.Sleep(600 * time.Millisecond)
				de.mu.Lock()
				de.endpointState[other] = &endpointState{index: 1}
				if row.active {
					de.lastSendData = mono.Now().Add(20*time.Millisecond - 5*time.Second) // recent for 20 ms more
				}
				at := mono.Now()
				de.startDiscoPingLocked(epAddr{ap: other}, at, pingDiscovery, 0, nil)
				if !row.active {
					de.lastSendData = at
				}
				var tx stun.TxID
				for id, sp := range de.sentPing {
					if sp.to.ap == other && sp.at == at {
						tx = id
					}
				}
				de.mu.Unlock()
				time.Sleep(50 * time.Millisecond)
				if !recoveryTestDeliver(de, tx, other, recoveryTestDisco) {
					t.Fatal("pong did not match its sent ping")
				}
				synctest.Wait()
				want, callbacks := best, 0
				if row.active {
					want, callbacks = other, 1
				}
				if de.bestAddr.ap != want || len(validated) != callbacks {
					t.Errorf("data active when the ping left: %t; best=%v callbacks=%d, want %v and %d",
						row.active, de.bestAddr.ap, len(validated), want, callbacks)
				}
			})
		})
	}
}

// A peer relay path keeps upstream's 6.5 s trust: the silence window is for
// direct paths, and a relay best is not mirrored to DERP inside that time.
func TestDirectPathRecoveryPeerRelayKeepsTrust(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		_, de, _ := recoveryTestEndpoint(t, true)
		relay := addrQuality{
			ap:      netip.MustParseAddrPort("198.51.100.1:3478"),
			latency: 10 * time.Millisecond,
		}
		relay.vni.Set(7)
		now := mono.Now()
		de.mu.Lock()
		de.setBestAddrLocked(relay)
		de.bestAddrAt = now
		de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
		de.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
		de.mu.Unlock()
		mirrored := func() bool {
			de.mu.Lock()
			defer de.mu.Unlock()
			udp, derp, _ := de.addrForSendLocked(mono.Now(), false)
			if udp != relay.epAddr {
				t.Errorf("addrForSendLocked udp=%v, want the relay %v", udp, relay.epAddr)
			}
			return derp.IsValid()
		}
		time.Sleep(directPathSilenceWindow + time.Second)
		if mirrored() {
			t.Error("a relay best was mirrored to DERP inside the 6.5 s trust")
		}
		time.Sleep(trustUDPAddrDuration - (directPathSilenceWindow + time.Second))
		if mirrored() {
			t.Error("a relay best was mirrored to DERP at its trust bound")
		}
		time.Sleep(time.Nanosecond)
		if !mirrored() {
			t.Error("a relay best past its trust was not mirrored to DERP")
		}
	})
}

// A reply is late from pingTimeoutDuration on: it can renew the silence window of
// the path it came over and does nothing else. From directPathLateReplyHorizon on
// it is not a reply at all.
func TestDirectPathRecoveryLateReplies(t *testing.T) {
	recoveryTestTimeouts(t)
	t.Run("cutoff", func(t *testing.T) {
		for _, row := range []struct {
			name  string
			age   time.Duration
			known bool
		}{
			{"just-late", pingTimeoutDuration, true},
			{"just-before-the-cutoff", directPathLateReplyHorizon - time.Nanosecond, true},
			{"at-the-cutoff", directPathLateReplyHorizon, false},
			{"long-gone", 2 * directPathLateReplyHorizon, false},
		} {
			t.Run(row.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					recoveryTestClock()
					time.Sleep(time.Minute)
					_, de, _ := recoveryTestEndpoint(t, true)
					best := de.bestAddr.ap
					const size = 1300
					metric := getPeerMTUsProbedMetric(pingSizeToPktLen(size, epAddr{ap: best}))
					before := metric.Value()
					tx := recoveryTestInject(de, sentPing{
						to: epAddr{ap: best}, at: mono.Now().Add(-row.age), purpose: pingHeartbeat, size: size,
					})
					known := recoveryTestDeliver(de, tx, best, recoveryTestDisco)
					want := before
					if row.known {
						want++
					}
					if known != row.known || metric.Value() != want {
						t.Errorf("reply aged %v: known=%t MTU metric %d->%d, want known=%t and %d",
							row.age, known, before, metric.Value(), row.known, want)
					}
				})
			})
		}
	})
	type lateRow struct {
		name    string
		purpose discoPingPurpose
		setup   func(de *endpoint, now mono.Time)
		src     netip.AddrPort // zero: the address the ping went to
		disco   key.DiscoPublic
		renews  bool
	}
	for _, row := range []lateRow{
		{name: "heartbeat-renews", purpose: pingHeartbeat, renews: true},
		{name: "cli-renews-without-its-callback", purpose: pingCLI, renews: true},
		{name: "path-expired", purpose: pingHeartbeat, setup: func(de *endpoint, _ mono.Time) {
			de.stopLivenessLocked()
		}},
		{name: "other-source", purpose: pingHeartbeat, src: netip.MustParseAddrPort("192.0.2.7:7")},
		{name: "disco-changed", purpose: pingHeartbeat, disco: key.NewDisco().Public()},
		{name: "before-the-episode", purpose: pingHeartbeat, setup: func(de *endpoint, now mono.Time) {
			de.freshAfter = now.Add(-time.Second)
		}},
		{name: "before-the-tenure", purpose: pingHeartbeat, setup: func(de *endpoint, now mono.Time) {
			de.bestAddrSince = now.Add(-3 * time.Second)
		}},
		{name: "a-b-a-switch", purpose: pingHeartbeat, setup: func(de *endpoint, _ mono.Time) {
			prev := de.bestAddr
			de.setBestAddrLocked(addrQuality{
				ap:      netip.MustParseAddrPort("192.0.2.9:9"),
				latency: time.Millisecond,
			})
			de.setBestAddrLocked(prev)
		}},
		{name: "discovery-ping", purpose: pingDiscovery},
	} {
		t.Run("rejections/"+row.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				time.Sleep(time.Minute)
				publications := make(chan DirectPath, 4)
				_, de := recoveryTestEndpointFunc(t, true, func(_ key.NodePublic, p DirectPath) { publications <- p })
				time.Sleep(time.Second) // a renewal now differs from the fixture's state
				now := mono.Now()
				best := de.bestAddr
				de.mu.Lock()
				de.bestAddrSince = now.Add(-30 * time.Second) // in use well before the ping
				if row.setup != nil {
					row.setup(de, now)
				}
				de.mu.Unlock()
				was := recoveryTestLivenessState(de)
				wasAt := de.bestAddrAt
				callbacks := make(chan struct{}, 1)
				sp := sentPing{to: epAddr{ap: best.ap}, at: now.Add(-5200 * time.Millisecond), purpose: row.purpose}
				if row.purpose == pingCLI {
					sp.resCB = &pingResultAndCallback{
						res: &ipnstate.PingResult{}, cb: func(*ipnstate.PingResult) { callbacks <- struct{}{} },
					}
				}
				src, dk := row.src, row.disco
				if !src.IsValid() {
					src = best.ap
				}
				if dk.IsZero() {
					dk = recoveryTestDisco
				}
				if !recoveryTestDeliver(de, recoveryTestInject(de, sp), src, dk) {
					t.Fatal("a reply aged 5.2s did not match its ping")
				}
				synctest.Wait()
				got := recoveryTestLivenessState(de)
				if len(callbacks) != 0 {
					t.Error("a late reply ran the ping's callback")
				}
				if row.renews {
					wantLive := now.Add(directPathSilenceWindow)
					if got.liveUntil != wantLive || de.bestAddrAt != now ||
						got.trustBestAddrUntil != now.Add(trustUDPAddrDuration) {
						t.Errorf("late reply: liveUntil=%v bestAddrAt=%v trust=%v, want %v, %v, %v",
							got.liveUntil, de.bestAddrAt, got.trustBestAddrUntil,
							wantLive, now, now.Add(trustUDPAddrDuration))
					}
					select {
					case p := <-publications:
						if p.Addr != best.ap || p.Changed || p.ValidUntil != wantLive || p.Latency != now.Sub(sp.at) {
							t.Errorf("published %+v, want %v, not Changed, valid until %v, latency %v",
								p, best.ap, wantLive, now.Sub(sp.at))
						}
					default:
						t.Error("a renewing late reply published nothing")
					}
					return
				}
				if got.liveUntil != was.liveUntil || de.bestAddrAt != wasAt ||
					got.trustBestAddrUntil != was.trustBestAddrUntil ||
					got.bestAddr != was.bestAddr || len(publications) != 0 {
					t.Errorf("a rejected late reply changed state: "+
						"liveUntil=%v bestAddrAt=%v trust=%v best=%v publications=%d",
						got.liveUntil, de.bestAddrAt, got.trustBestAddrUntil, got.bestAddr, len(publications))
				}
			})
		})
	}
	// A path whose replies take 5.2 s (past the ping timeout) is not removed while
	// they keep arriving: a ping that times out on a live path is kept, and its
	// reply renews the window each half-second. The pings' callbacks never run.
	t.Run("rolling-5200ms-round-trip", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			time.Sleep(time.Minute)
			publications := make(chan DirectPath, 1024) // a full channel would block under de.mu
			c, de := recoveryTestEndpointFunc(t, true, func(_ key.NodePublic, p DirectPath) { publications <- p })
			start, best := mono.Now(), de.bestAddr
			de.mu.Lock()
			// The replies that were due before the first ping went out kept the path
			// alive until now; the first reply to a ping sent from here arrives at 5.2s.
			de.bestAddrSince = start.Add(-time.Minute)
			de.liveUntil = start.Add(6 * time.Second)
			de.armSilenceTimerLocked(de.bestAddr.epAddr, start, de.liveUntil)
			de.lastSendData, de.lastSendExt = start, start
			de.mu.Unlock()
			de.heartbeat()
			callbacks := make(chan struct{}, 8)
			unknown := make(chan stun.TxID, 64)
			scheduled := make(map[stun.TxID]bool)
			for step := range 40 {
				de.mu.Lock()
				de.lastSendData = mono.Now()
				de.mu.Unlock()
				if step == 2 || step == 3 {
					de.discoPing(&ipnstate.PingResult{}, 0, func(*ipnstate.PingResult) { callbacks <- struct{}{} })
				}
				de.mu.Lock()
				for tx, sp := range de.sentPing {
					if scheduled[tx] || sp.to != best.epAddr || (sp.purpose != pingHeartbeat && sp.purpose != pingCLI) {
						continue
					}
					scheduled[tx] = true
					time.AfterFunc(sp.at.Add(5200*time.Millisecond).Sub(mono.Now()), func() {
						if !recoveryTestDeliver(de, tx, best.ap, recoveryTestDisco) {
							unknown <- tx
						}
					})
				}
				de.mu.Unlock()
				time.Sleep(500 * time.Millisecond)
				synctest.Wait()
			}
			state := recoveryTestLivenessState(de)
			if why := recoveryTestReSTUN(c); why != "" || state.bestAddr.epAddr != best.epAddr ||
				state.freshAfter != 0 || !state.liveUntil.After(mono.Now()) {
				t.Errorf("rolling replies: ReSTUN=%q best=%v freshAfter=%v liveUntil=%v, "+
					"want none, %v, 0, a future time",
					why, state.bestAddr, state.freshAfter, state.liveUntil, best)
			}
			if len(callbacks) != 0 || len(unknown) != 0 {
				t.Errorf("callbacks=%d unmatched replies=%d, want 0 and 0", len(callbacks), len(unknown))
			}
			n := len(publications)
			for range n {
				if p := <-publications; p.Addr != best.ap || p.Changed {
					t.Errorf("published %+v, want %v and not Changed", p, best.ap)
				}
			}
			if n == 0 {
				t.Error("late replies published nothing")
			}
		})
	})
	// Only the replies to CLI pings arrive here, so they alone keep an idle peer's
	// 5.2 s round-trip path alive: a CLI ping that times out on a live path is kept,
	// and its late reply renews the window. The replies to pings sent before the first one here bridge the first
	// 5.2 s. The pings' callbacks never run past 5.0 s, and nothing is published but
	// unchanged renewals of the same path.
	t.Run("rolling-5200ms-round-trip-idle-cli", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			time.Sleep(time.Minute)
			publications := make(chan DirectPath, 256)
			c, de := recoveryTestEndpointFunc(t, true, func(_ key.NodePublic, p DirectPath) { publications <- p })
			best := de.bestAddr
			de.mu.Lock()
			de.bestAddrSince = mono.Now().Add(-time.Minute)
			de.mu.Unlock()
			callbacks := make(chan struct{}, 64)
			unknown := make(chan stun.TxID, 64)
			scheduled := make(map[stun.TxID]bool)
			for step := range 40 {
				if step < 10 {
					// A CLI ping sent 5.2 s before this step, from before the first
					// one below: its reply arrives now.
					tx := recoveryTestInject(de, sentPing{
						to: best.epAddr, at: mono.Now().Add(-5200 * time.Millisecond), purpose: pingCLI,
					})
					if !recoveryTestDeliver(de, tx, best.ap, recoveryTestDisco) {
						unknown <- tx
					}
				}
				de.discoPing(&ipnstate.PingResult{}, 0, func(*ipnstate.PingResult) { callbacks <- struct{}{} })
				de.mu.Lock()
				for tx, sp := range de.sentPing {
					if scheduled[tx] || sp.to != best.epAddr || sp.purpose != pingCLI {
						continue
					}
					scheduled[tx] = true
					time.AfterFunc(sp.at.Add(5200*time.Millisecond).Sub(mono.Now()), func() {
						if !recoveryTestDeliver(de, tx, best.ap, recoveryTestDisco) {
							unknown <- tx
						}
					})
				}
				de.mu.Unlock()
				time.Sleep(500 * time.Millisecond)
				synctest.Wait()
			}
			state := recoveryTestLivenessState(de)
			de.mu.Lock()
			idle := de.lastSendData.IsZero()
			de.mu.Unlock()
			if why := recoveryTestReSTUN(c); !idle || why != "" || state.bestAddr.epAddr != best.epAddr ||
				state.freshAfter != 0 || !state.liveUntil.After(mono.Now()) {
				t.Errorf("idle CLI rolling replies: idle=%t ReSTUN=%q best=%v freshAfter=%v liveUntil=%v, "+
					"want true, none, %v, 0, a future time",
					idle, why, state.bestAddr, state.freshAfter, state.liveUntil, best)
			}
			if len(callbacks) != 0 || len(unknown) != 0 {
				t.Errorf("idle CLI rolling replies: callbacks=%d unmatched replies=%d, want 0 and 0",
					len(callbacks), len(unknown))
			}
			n := len(publications)
			for range n {
				if p := <-publications; p.Addr != best.ap || p.Changed {
					t.Errorf("idle CLI rolling replies: published %+v, want %v and not Changed", p, best.ap)
				}
			}
			if n == 0 {
				t.Error("idle CLI rolling replies: late replies published nothing")
			}
		})
	})
	// A reply that arrives at or past the cutoff is not a pong, whichever ping it
	// answers: a UDP lifetime probe whose timer stalled past the cutoff ends as
	// timed out, not as a reply that moves the probe to its next cliff.
	t.Run("cutoff-ends-a-lifetime-probe-as-timed-out", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			time.Sleep(time.Minute)
			_, de, _ := recoveryTestEndpoint(t, true)
			best := de.bestAddr.ap
			tx := recoveryTestInject(de, sentPing{
				to: epAddr{ap: best}, at: mono.Now().Add(-directPathLateReplyHorizon),
				purpose: pingHeartbeatForUDPLifetime,
			})
			probe := &probeUDPLifetime{config: *defaultProbeUDPLifetimeConfig, cycleActive: true, lastTxID: tx}
			de.mu.Lock()
			de.probeUDPLifetime = probe
			de.mu.Unlock()
			known := recoveryTestDeliver(de, tx, best, recoveryTestDisco)
			de.mu.Lock()
			active, cliff := probe.cycleActive, probe.currentCliff
			de.mu.Unlock()
			if known || active || cliff != 0 {
				t.Errorf("reply aged %v to a lifetime probe: known=%t cycleActive=%t currentCliff=%d, "+
					"want known=false, cycleActive=false, currentCliff=0 (timed out)",
					directPathLateReplyHorizon, known, active, cliff)
			}
		})
	})
}

// A ping that was sent before bestAddr was last confirmed says nothing about the
// path that confirmation proved: its timeout leaves bestAddr alone.
func TestDirectPathRecoveryTimeoutGuard(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, row := range []string{"pre-confirmation", "post-confirmation"} {
		t.Run(row, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				time.Sleep(time.Minute)
				publications := make(chan DirectPath, 8)
				_, de := recoveryTestEndpointFunc(t, true, func(_ key.NodePublic, p DirectPath) { publications <- p })
				time.Sleep(time.Second)
				best := de.bestAddr
				recoveryTestPong(t, de, best.ap, mono.Now().Add(-time.Millisecond)) // confirms and publishes the path
				if len(publications) != 1 {
					t.Fatalf("the confirming pong published %d times, want 1", len(publications))
				}
				<-publications
				confirmedAt := mono.Now()
				de.mu.Lock()
				de.stopLivenessLocked() // the window has ended; bestAddr stays for the recovery
				de.mu.Unlock()
				at := confirmedAt
				if row == "pre-confirmation" {
					at = confirmedAt.Add(-time.Second)
				}
				de.discoPingTimeout(recoveryTestInject(de, sentPing{to: best.epAddr, at: at, purpose: pingHeartbeat}))
				de.mu.Lock()
				cur := de.bestAddr
				de.mu.Unlock()
				if row == "pre-confirmation" {
					if cur.epAddr != best.epAddr || len(publications) != 0 {
						t.Errorf("timeout of an obsolete ping: best=%v publications=%d, want %v and 0",
							cur, len(publications), best)
					}
					return
				}
				if cur.ap.IsValid() || len(publications) != 1 {
					t.Fatalf("timeout of a recovery probe: best=%v publications=%d, want cleared and 1",
						cur, len(publications))
				}
				if p := <-publications; p.Addr.IsValid() {
					t.Errorf("published %+v, want a clear", p)
				}
			})
		})
	}
}

// recoveryTestAnswer runs the clock for d while addr answers every ping within
// 10 ms, as a working path does. It returns the longest time without a ping to
// addr and reports whether the path stayed trusted throughout.
func recoveryTestAnswer(
	de *endpoint, addr netip.AddrPort, dk key.DiscoPublic, d time.Duration,
) (gap time.Duration, trusted bool) {
	last, trusted := mono.Now(), true
	for end := last.Add(d); mono.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		de.mu.Lock()
		var due []stun.TxID
		for tx, sp := range de.sentPing {
			if sp.to.ap == addr {
				due = append(due, tx)
			}
		}
		trusted = trusted && de.directTrustedLocked(mono.Now())
		de.mu.Unlock()
		if len(due) > 0 {
			gap = max(gap, mono.Since(last))
			last = mono.Now()
		}
		for _, tx := range due {
			recoveryTestDeliver(de, tx, addr, dk)
		}
	}
	return max(gap, mono.Since(last)), trusted
}

// recoveryTestNextProbe runs the clock until addr is pinged again and returns how
// long that took, or 10 s if it was not.
func recoveryTestNextProbe(de *endpoint, addr netip.AddrPort) time.Duration {
	const limit = 10 * time.Second
	lastPing := func() mono.Time { return recoveryTestLivenessState(de).lastPing[addr] }
	start, was := mono.Now(), lastPing()
	for mono.Since(start) < limit {
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		if lastPing() != was {
			return mono.Since(start)
		}
	}
	return limit
}

// A peer that the map dropped never gets a probe timer back, even from a caller
// that still holds its endpoint. An endpoint that a zeroed private key reset
// stays in the map: it has no probe timer while the Conn has no key, and gets
// one with the key, with no further event.
func TestDirectPathProbeRetirement(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, how := range []string{"removed", "private-key-zeroed"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				c, de, _ := recoveryTestEndpoint(t, true)
				addr, nodeKey := de.bestAddr.ap, c.privateKey
				if how == "removed" {
					c.mu.Lock()
					c.peerMap.deleteEndpoint(de)
					c.mu.Unlock()
				} else if err := c.SetPrivateKey(key.NodePrivate{}); err != nil {
					t.Fatal(err)
				}
				// The reset endpoint has no address left, so the send may fail.
				if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
					t.Log(err)
				}
				de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{addr}})
				if how != "removed" {
					de.noteConnectivityChange() // what a rebind does to each peer
					synctest.Wait()
					de.mu.Lock()
					if de.heartBeatTimer != nil {
						t.Error("keyless peer: probe timer armed, want none")
					}
					de.mu.Unlock()
					if err := c.SetPrivateKey(nodeKey); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				de.mu.Lock()
				defer de.mu.Unlock()
				if how == "removed" && (!de.removed || de.heartBeatTimer != nil) {
					t.Errorf("removed peer: removed=%t timer armed=%t, want true and false",
						de.removed, de.heartBeatTimer != nil)
				}
				if how != "removed" && (de.removed || de.heartBeatTimer == nil) {
					t.Errorf("reset peer: removed=%t timer armed=%t, want false and true",
						de.removed, de.heartBeatTimer != nil)
				}
			})
		})
	}
}

// A disco key change does not stop the probing: once the path answers under the
// new key, a pause in the data leaves it live and probed as for a peer with data.
func TestDirectPathProbeSurvivesDiscoKeyChange(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de, _ := recoveryTestEndpoint(t, true)
		addr, newDisco := de.bestAddr.ap, key.NewDisco().Public()
		send := func() {
			if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
				t.Fatal(err)
			}
		}
		send()
		// The peer map upsert also indexes the new key, which disco sends require.
		c.mu.Lock()
		c.upsertPeerLocked(publishTestNode(de, newDisco, addr), debugFlags{}, 1)
		c.mu.Unlock()
		recoveryTestAnswer(de, addr, newDisco, time.Second)
		for _, phase := range []string{"data pause", "data resumed"} {
			if phase == "data resumed" {
				send()
			}
			gap, trusted := recoveryTestAnswer(de, addr, newDisco, 2*time.Second)
			if !trusted || gap > directPathActiveInterval*6/5+10*time.Millisecond {
				t.Errorf("%s: trusted=%t longest gap=%v, want true and at most 310ms", phase, trusted, gap)
			}
		}
	})
}

// Heartbeats turned off and on again within the data window resume the probing,
// at the active cadence and then at the idle one.
func TestDirectPathProbeResumesWhenReenabled(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		_, de, _ := recoveryTestEndpoint(t, true)
		addr := de.bestAddr.ap
		if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
			t.Fatal(err)
		}
		recoveryTestAnswer(de, addr, recoveryTestDisco, time.Second)
		de.setHeartbeatDisabled(true)
		if recoveryTestLivenessState(de).heartBeatTimer != nil {
			t.Error("disabling heartbeats left the probe timer armed")
		}
		time.Sleep(time.Second)
		de.setHeartbeatDisabled(false)
		slack := 10 * time.Millisecond
		gap, trusted := recoveryTestAnswer(de, addr, recoveryTestDisco, time.Second)
		if !trusted || gap > directPathActiveInterval*6/5+slack {
			t.Errorf("with data: trusted=%t longest gap=%v, want true and at most 310ms", trusted, gap)
		}
		recoveryTestAnswer(de, addr, recoveryTestDisco, 5*time.Second) // the data goes quiet
		gap, trusted = recoveryTestAnswer(de, addr, recoveryTestDisco, 3*time.Second)
		if !trusted || gap <= directPathActiveInterval*6/5+slack || gap > directPathIdleInterval*6/5+slack {
			t.Errorf("without data: trusted=%t longest gap=%v, want true and over 310ms, at most 610ms", trusted, gap)
		}
	})
}

// With heartbeats disabled the window's end still publishes the clear, but
// nothing is pinged and no probe timer is armed, by it, by data or by a pong.
func TestDirectPathProbeDisabledHeartbeats(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		rec := &pathRecorder{}
		_, de := recoveryTestEndpointFunc(t, true, rec.record)
		addr := de.bestAddr.ap
		recoveryTestPong(t, de, addr, mono.Now().Add(-time.Millisecond))
		rec.take()
		de.setHeartbeatDisabled(true)
		idle := func(what string) {
			synctest.Wait()
			de.mu.Lock()
			defer de.mu.Unlock()
			if len(de.sentPing) != 0 || de.heartBeatTimer != nil {
				t.Errorf("%s: pings=%d timer armed=%t, want 0 and false",
					what, len(de.sentPing), de.heartBeatTimer != nil)
			}
		}
		time.Sleep(directPathSilenceWindow)
		idle("the window ending")
		wantPublications(t, rec, "the window ending", DirectPath{})
		if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
			t.Fatal(err)
		}
		idle("data")
		recoveryTestPong(t, de, addr, mono.Now().Add(-time.Millisecond))
		idle("a pong")
	})
}

// The silence timer of a window that a later pong replaced does nothing, even if
// it had already fired.
func TestDirectPathProbeReplacedSilenceTimer(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de, _ := recoveryTestEndpoint(t, true)
		best, replaced := de.bestAddr, de.liveUntil
		time.Sleep(time.Second)
		recoveryTestPong(t, de, best.ap, mono.Now().Add(-time.Millisecond))
		de.onSilenceExpiry(best.epAddr, replaced)
		synctest.Wait()
		state := recoveryTestLivenessState(de)
		if state.liveUntil != mono.Now().Add(directPathSilenceWindow) || state.freshAfter != 0 {
			t.Errorf("liveUntil=%v freshAfter=%v, want the renewed window and 0", state.liveUntil, state.freshAfter)
		}
		if why := recoveryTestReSTUN(c); why != "" {
			t.Errorf("ReSTUN=%q, want none", why)
		}
	})
}

// A trusted path is probed at the active or idle cadence until it has been silent
// for that cadence plus 250 ms, then at the suspect cadence, and every delay is
// jittered by up to a fifth.
func TestDirectPathProbeCadence(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, row := range []struct {
		name    string
		active  bool
		silence time.Duration
		nominal time.Duration
	}{
		{"active", true, 499 * time.Millisecond, directPathActiveInterval},
		{"active-suspect", true, 500 * time.Millisecond, directPathSuspectInterval},
		{"idle", false, 749 * time.Millisecond, directPathIdleInterval},
		{"idle-suspect", false, 750 * time.Millisecond, directPathSuspectInterval},
	} {
		t.Run(row.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, true)
				de.mu.Lock()
				defer de.mu.Unlock()
				now := mono.Now()
				if row.active {
					de.lastSendData = now
				}
				de.bestAddrAt = now.Add(-row.silence)
				seen := map[time.Duration]bool{}
				for range 64 {
					d := de.nextDirectPathProbeIntervalLocked(now)
					if d < row.nominal*4/5 || d > row.nominal*6/5 {
						t.Fatalf("delay=%v, want within a fifth of %v", d, row.nominal)
					}
					seen[d] = true
				}
				if len(seen) < 2 {
					t.Errorf("64 delays were all %v, want them jittered", seen)
				}
			})
		})
	}
}

// A peer with no trusted path and no data backs off from 500 ms to 5 s, and any
// sign that it may be reachable brings the next probe back within 600 ms.
func TestDirectPathProbeBackoff(t *testing.T) {
	recoveryTestTimeouts(t)
	other := netip.MustParseAddrPort("192.0.2.2:5678")
	for _, event := range []string{"ping", "pong", "netmap", "callmemaybe", "rebind"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, true)
				addr := de.bestAddr.ap
				de.mu.Lock()
				de.clearBestAddrLocked()
				de.syncDirectPathProbeLocked()
				de.mu.Unlock()
				const step = 10 * time.Millisecond // the clock's step in recoveryTestNextProbe
				for i, nominal := range []time.Duration{
					500 * time.Millisecond, time.Second, 2 * time.Second,
					4 * time.Second, 5 * time.Second, 5 * time.Second,
				} {
					got := recoveryTestNextProbe(de, addr)
					if got < nominal*4/5-step || got > nominal*6/5+step {
						t.Fatalf("probe %d came after %v, want within a fifth of %v", i, got, nominal)
					}
				}
				switch event {
				case "ping":
					de.addCandidateEndpoint(addr, stun.NewTxID())
				case "pong":
					recoveryTestPong(t, de, addr, mono.Now().Add(-time.Millisecond))
				case "netmap":
					de.updateFromNode(publishTestNode(de, de.disco.Load().keyFromControl(), addr, other), false, false)
				case "callmemaybe":
					de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{addr}})
				case "rebind":
					de.noteConnectivityChange()
				default:
					t.Fatalf("unknown event %q", event)
				}
				synctest.Wait()
				limit := directPathIdleInterval*6/5 + step
				if got := recoveryTestNextProbe(de, addr); got > limit {
					t.Errorf("after %s the next probe came after %v, want at most %v", event, got, limit)
				}
			})
		})
	}
}

// With no trusted path, a ping from a known address gets a ping back at once,
// even just after a probe to it, and at most one every 500 ms however fast the
// pings arrive.
func TestDirectPathProbePingBack(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		_, de, _ := recoveryTestEndpoint(t, true)
		addr := de.bestAddr.ap // the helper has just pinged it
		de.mu.Lock()
		de.clearBestAddrLocked()
		de.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		for i, step := range []struct {
			after time.Duration
			want  int
		}{
			{0, 1},
			{time.Millisecond, 0},
			{directPathIdleInterval - 2*time.Millisecond, 0},
			{time.Millisecond, 1},
		} {
			time.Sleep(step.after)
			at := mono.Now()
			de.addCandidateEndpoint(addr, stun.NewTxID())
			synctest.Wait()
			got := 0
			de.mu.Lock()
			de.stopHeartbeatLocked() // no probe tick between steps
			for _, sp := range de.sentPing {
				if sp.to.ap == addr && sp.at == at {
					got++
				}
			}
			de.mu.Unlock()
			if got != step.want {
				t.Errorf("ping %d from the peer: %d pings back, want %d", i, got, step.want)
			}
		}
	})
}

// Data sent steadily over an unestablished path does not put off asking the peer
// to call back: that happens about every 5 s.
func TestDirectPathProbeCallMeMaybeUnderData(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de, _ := recoveryTestEndpoint(t, true)
		writes := captureDERPDataWrites(c)
		c.mu.Lock()
		c.lastEndpoints, c.lastEndpointsTime = orderedTestEndpoints(1), time.Now()
		c.mu.Unlock()
		de.mu.Lock()
		de.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
		de.clearBestAddrLocked()
		de.mu.Unlock()
		var asked []mono.Time
		for range 160 {
			if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			for len(writes) > 0 {
				// The only disco message this peer is sent over DERP is CallMeMaybe.
				if wr := <-writes; wr.isDisco {
					asked = append(asked, mono.Now())
				}
			}
		}
		if len(asked) < 3 {
			t.Fatalf("asked the peer to call back %d times in 16s, want at least 3", len(asked))
		}
		for i := 1; i < len(asked); i++ {
			if gap := asked[i].Sub(asked[i-1]); gap < 4900*time.Millisecond || gap > 5700*time.Millisecond {
				t.Errorf("call-me-maybe %d came %v after the one before, want about 5s", i, gap)
			}
		}
	})
}

// With no trusted direct path, a trusted UDP peer relay path is still pinged.
func TestDirectPathProbePeerRelayHeartbeat(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		_, de, _ := recoveryTestEndpoint(t, true)
		relay := addrQuality{ap: netip.MustParseAddrPort("198.51.100.1:3478"), latency: 10 * time.Millisecond}
		relay.vni.Set(7)
		de.mu.Lock()
		de.setBestAddrLocked(relay)
		de.trustBestAddrUntil = mono.Now().Add(trustUDPAddrDuration)
		de.mu.Unlock()
		de.heartbeat()
		synctest.Wait()
		de.mu.Lock()
		defer de.mu.Unlock()
		n := 0
		for _, sp := range de.sentPing {
			if sp.to == relay.epAddr && sp.purpose == pingHeartbeat {
				n++
			}
		}
		if n != 1 {
			t.Errorf("heartbeat pings to the peer relay=%d, want 1", n)
		}
	})
}

// A heartbeat ping that timed out on a live path is kept until 15 s after it was
// sent: a reply just before that renews the path, and at 15 s it is no reply.
func TestDirectPathProbeLateReplyHorizon(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, row := range []struct {
		age   time.Duration
		known bool
	}{{14500 * time.Millisecond, true}, {15 * time.Second, false}} {
		t.Run(row.age.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, true)
				best := de.bestAddr.ap
				const size = 1300
				metric := getPeerMTUsProbedMetric(pingSizeToPktLen(size, epAddr{ap: best}))
				de.mu.Lock()
				sent := mono.Now()
				de.startDiscoPingLocked(epAddr{ap: best}, sent, pingHeartbeat, size, nil)
				var tx stun.TxID
				for id := range de.sentPing {
					tx = id
				}
				de.mu.Unlock()
				// Other replies keep the path live in the meantime.
				for range 14 {
					time.Sleep(time.Second)
					recoveryTestPong(t, de, best, mono.Now().Add(-time.Millisecond))
				}
				before := metric.Value()
				time.Sleep(sent.Add(row.age).Sub(mono.Now()))
				synctest.Wait()
				known := recoveryTestDeliver(de, tx, best, recoveryTestDisco)
				synctest.Wait()
				want := before
				if row.known {
					want++
				}
				if known != row.known || metric.Value() != want {
					t.Errorf("reply aged %v: known=%t MTU metric %d->%d, want known=%t and %d",
						row.age, known, before, metric.Value(), row.known, want)
				}
				de.mu.Lock()
				defer de.mu.Unlock()
				renewed := de.liveUntil == mono.Now().Add(directPathSilenceWindow)
				if row.known && (de.bestAddr.latency != row.age || !renewed) {
					t.Errorf("late reply: latency=%v liveUntil=%v, want %v and a renewed window",
						de.bestAddr.latency, de.liveUntil, row.age)
				}
			})
		})
	}
}

func TestProbeUDPLifetimeConfig_Equals(t *testing.T) {
	tests := []struct {
		name string
		a    *ProbeUDPLifetimeConfig
		b    *ProbeUDPLifetimeConfig
		want bool
	}{
		{
			"both sides nil",
			nil,
			nil,
			true,
		},
		{
			"equal pointers",
			defaultProbeUDPLifetimeConfig,
			defaultProbeUDPLifetimeConfig,
			true,
		},
		{
			"a nil",
			nil,
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second},
				CycleCanStartEvery: time.Hour,
			},
			false,
		},
		{
			"b nil",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second},
				CycleCanStartEvery: time.Hour,
			},
			nil,
			false,
		},
		{
			"Cliffs unequal",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second},
				CycleCanStartEvery: time.Hour,
			},
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second * 2},
				CycleCanStartEvery: time.Hour,
			},
			false,
		},
		{
			"CycleCanStartEvery unequal",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second},
				CycleCanStartEvery: time.Hour,
			},
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second},
				CycleCanStartEvery: time.Hour * 2,
			},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.a.Equals(tt.b); got != tt.want {
				t.Errorf("Equals() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestProbeUDPLifetimeConfig_Valid(t *testing.T) {
	tests := []struct {
		name string
		p    *ProbeUDPLifetimeConfig
		want bool
	}{
		{
			"default config valid",
			defaultProbeUDPLifetimeConfig,
			true,
		},
		{
			"no cliffs",
			&ProbeUDPLifetimeConfig{
				CycleCanStartEvery: time.Hour,
			},
			false,
		},
		{
			"zero CycleCanStartEvery",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second * 10},
				CycleCanStartEvery: 0,
			},
			false,
		},
		{
			"cliff too small",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{min(udpLifetimeProbeCliffSlack*2, heartbeatInterval)},
				CycleCanStartEvery: time.Hour,
			},
			false,
		},
		{
			"duplicate Cliffs values",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second * 2, time.Second * 2},
				CycleCanStartEvery: time.Hour,
			},
			false,
		},
		{
			"Cliffs not ascending",
			&ProbeUDPLifetimeConfig{
				Cliffs:             []time.Duration{time.Second * 2, time.Second * 1},
				CycleCanStartEvery: time.Hour,
			},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.p.Valid(); got != tt.want {
				t.Errorf("Valid() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_endpoint_maybeProbeUDPLifetimeLocked(t *testing.T) {
	var lowerPriv, higherPriv key.DiscoPrivate
	var lower, higher key.DiscoPublic
	privA := key.NewDisco()
	privB := key.NewDisco()
	a := privA.Public()
	b := privB.Public()
	if a.String() < b.String() {
		lower = a
		higher = b
		lowerPriv = privA
		higherPriv = privB
	} else {
		lower = b
		higher = a
		lowerPriv = privB
		higherPriv = privA
	}
	addr := addrQuality{epAddr: epAddr{ap: netip.MustParseAddrPort("1.1.1.1:1")}}
	newProbeUDPLifetime := func() *probeUDPLifetime {
		return &probeUDPLifetime{
			config: *defaultProbeUDPLifetimeConfig,
		}
	}

	tests := []struct {
		name                     string
		localDisco               key.DiscoPublic
		remoteDisco              *key.DiscoPublic
		probeUDPLifetimeFn       func() *probeUDPLifetime
		bestAddr                 addrQuality
		wantAfterInactivityForFn func(*probeUDPLifetime) time.Duration
		wantMaybe                bool
	}{
		{
			name:        "nil-probeUDPLifetime",
			localDisco:  higher,
			remoteDisco: &lower,
			probeUDPLifetimeFn: func() *probeUDPLifetime {
				return nil
			},
			bestAddr: addr,
		},
		{
			name:               "local-higher-disco-key",
			localDisco:         higher,
			remoteDisco:        &lower,
			probeUDPLifetimeFn: newProbeUDPLifetime,
			bestAddr:           addr,
		},
		{
			name:               "remote-no-disco-key",
			localDisco:         higher,
			remoteDisco:        nil,
			probeUDPLifetimeFn: newProbeUDPLifetime,
			bestAddr:           addr,
		},
		{
			name:               "invalid-bestAddr",
			localDisco:         lower,
			remoteDisco:        &higher,
			probeUDPLifetimeFn: newProbeUDPLifetime,
			bestAddr:           addrQuality{},
		},
		{
			name:        "cycle-started-too-recently",
			localDisco:  lower,
			remoteDisco: &higher,
			probeUDPLifetimeFn: func() *probeUDPLifetime {
				lt := newProbeUDPLifetime()
				lt.cycleActive = false
				lt.cycleStartedAt = time.Now()
				return lt
			},
			bestAddr: addr,
		},
		{
			name:        "maybe-cliff-0-cycle-not-active",
			localDisco:  lower,
			remoteDisco: &higher,
			probeUDPLifetimeFn: func() *probeUDPLifetime {
				lt := newProbeUDPLifetime()
				lt.cycleActive = false
				lt.cycleStartedAt = time.Now().Add(-lt.config.CycleCanStartEvery).Add(-time.Second)
				return lt
			},
			bestAddr: addr,
			wantAfterInactivityForFn: func(lifetime *probeUDPLifetime) time.Duration {
				return lifetime.config.Cliffs[0] - udpLifetimeProbeCliffSlack
			},
			wantMaybe: true,
		},
		{
			name:        "maybe-cliff-0",
			localDisco:  lower,
			remoteDisco: &higher,
			probeUDPLifetimeFn: func() *probeUDPLifetime {
				lt := newProbeUDPLifetime()
				lt.cycleActive = true
				lt.currentCliff = 0
				return lt
			},
			bestAddr: addr,
			wantAfterInactivityForFn: func(lifetime *probeUDPLifetime) time.Duration {
				return lifetime.config.Cliffs[0] - udpLifetimeProbeCliffSlack
			},
			wantMaybe: true,
		},
		{
			name:        "maybe-cliff-1",
			localDisco:  lower,
			remoteDisco: &higher,
			probeUDPLifetimeFn: func() *probeUDPLifetime {
				lt := newProbeUDPLifetime()
				lt.cycleActive = true
				lt.currentCliff = 1
				return lt
			},
			bestAddr: addr,
			wantAfterInactivityForFn: func(lifetime *probeUDPLifetime) time.Duration {
				return lifetime.config.Cliffs[1] - udpLifetimeProbeCliffSlack
			},
			wantMaybe: true,
		},
		{
			name:        "maybe-cliff-2",
			localDisco:  lower,
			remoteDisco: &higher,
			probeUDPLifetimeFn: func() *probeUDPLifetime {
				lt := newProbeUDPLifetime()
				lt.cycleActive = true
				lt.currentCliff = 2
				return lt
			},
			bestAddr: addr,
			wantAfterInactivityForFn: func(lifetime *probeUDPLifetime) time.Duration {
				return lifetime.config.Cliffs[2] - udpLifetimeProbeCliffSlack
			},
			wantMaybe: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Conn{logf: func(msg string, args ...any) {}}
			if tt.localDisco.IsZero() {
				c.discoAtomic.Set(key.NewDisco())
			} else if tt.localDisco.Compare(lower) == 0 {
				c.discoAtomic.Set(lowerPriv)
			} else if tt.localDisco.Compare(higher) == 0 {
				c.discoAtomic.Set(higherPriv)
			} else {
				t.Fatalf("unexpected localDisco value")
			}
			de := &endpoint{
				c:        c,
				bestAddr: tt.bestAddr,
			}
			if tt.remoteDisco != nil {
				de.updateDiscoKey(*tt.remoteDisco)
			}
			p := tt.probeUDPLifetimeFn()
			de.probeUDPLifetime = p
			gotAfterInactivityFor, gotMaybe := de.maybeProbeUDPLifetimeLocked()
			var wantAfterInactivityFor time.Duration
			if tt.wantAfterInactivityForFn != nil {
				wantAfterInactivityFor = tt.wantAfterInactivityForFn(p)
			}
			if gotAfterInactivityFor != wantAfterInactivityFor {
				t.Errorf("maybeProbeUDPLifetimeLocked() gotAfterInactivityFor = %v, want %v", gotAfterInactivityFor, wantAfterInactivityFor)
			}
			if gotMaybe != tt.wantMaybe {
				t.Errorf("maybeProbeUDPLifetimeLocked() gotMaybe = %v, want %v", gotMaybe, tt.wantMaybe)
			}
		})
	}
}

func Test_epAddr_isDirectUDP(t *testing.T) {
	vni := packet.VirtualNetworkID{}
	vni.Set(7)
	tests := []struct {
		name string
		ap   netip.AddrPort
		vni  packet.VirtualNetworkID
		want bool
	}{
		{
			name: "true",
			ap:   netip.MustParseAddrPort("192.0.2.1:7"),
			vni:  packet.VirtualNetworkID{},
			want: true,
		},
		{
			name: "false-derp-magic-addr",
			ap:   netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 0),
			vni:  packet.VirtualNetworkID{},
			want: false,
		},
		{
			name: "false-vni-set",
			ap:   netip.MustParseAddrPort("192.0.2.1:7"),
			vni:  vni,
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := epAddr{
				ap:  tt.ap,
				vni: tt.vni,
			}
			if got := e.isDirect(); got != tt.want {
				t.Errorf("isDirect() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_endpoint_udpRelayEndpointReady(t *testing.T) {
	directAddrQuality := addrQuality{epAddr: epAddr{ap: netip.MustParseAddrPort("192.0.2.1:7")}}
	peerRelayAddrQuality := addrQuality{epAddr: epAddr{ap: netip.MustParseAddrPort("192.0.2.2:77")}, latency: time.Second}
	peerRelayAddrQuality.vni.Set(1)
	peerRelayAddrQualityHigherLatencySameServer := addrQuality{
		epAddr:  epAddr{ap: netip.MustParseAddrPort("192.0.2.3:77"), vni: peerRelayAddrQuality.vni},
		latency: peerRelayAddrQuality.latency * 10,
	}
	peerRelayAddrQualityHigherLatencyDiffServer := addrQuality{
		epAddr:           epAddr{ap: netip.MustParseAddrPort("192.0.2.3:77"), vni: peerRelayAddrQuality.vni},
		latency:          peerRelayAddrQuality.latency * 10,
		relayServerDisco: key.NewDisco().Public(),
	}
	peerRelayAddrQualityLowerLatencyDiffServer := addrQuality{
		epAddr:           epAddr{ap: netip.MustParseAddrPort("192.0.2.4:77"), vni: peerRelayAddrQuality.vni},
		latency:          peerRelayAddrQuality.latency / 10,
		relayServerDisco: key.NewDisco().Public(),
	}
	peerRelayAddrQualityEqualLatencyDiffServer := addrQuality{
		epAddr:           epAddr{ap: netip.MustParseAddrPort("192.0.2.4:77"), vni: peerRelayAddrQuality.vni},
		latency:          peerRelayAddrQuality.latency,
		relayServerDisco: key.NewDisco().Public(),
	}
	tests := []struct {
		name               string
		curBestAddr        addrQuality
		trustBestAddrUntil mono.Time
		maybeBest          addrQuality
		wantBestAddr       addrQuality
	}{
		{
			name:               "bestAddr-trusted-direct",
			curBestAddr:        directAddrQuality,
			trustBestAddrUntil: mono.Now().Add(1 * time.Hour),
			maybeBest:          peerRelayAddrQuality,
			wantBestAddr:       directAddrQuality,
		},
		{
			name:               "bestAddr-untrusted-direct",
			curBestAddr:        directAddrQuality,
			trustBestAddrUntil: mono.Now().Add(-1 * time.Hour),
			maybeBest:          peerRelayAddrQuality,
			wantBestAddr:       peerRelayAddrQuality,
		},
		{
			name:               "maybeBest-same-relay-higher-latency-trusted",
			curBestAddr:        peerRelayAddrQuality,
			trustBestAddrUntil: mono.Now().Add(1 * time.Hour),
			maybeBest:          peerRelayAddrQualityHigherLatencySameServer,
			wantBestAddr:       peerRelayAddrQualityHigherLatencySameServer,
		},
		{
			name:               "maybeBest-diff-relay-higher-latency-trusted",
			curBestAddr:        peerRelayAddrQuality,
			trustBestAddrUntil: mono.Now().Add(1 * time.Hour),
			maybeBest:          peerRelayAddrQualityHigherLatencyDiffServer,
			wantBestAddr:       peerRelayAddrQuality,
		},
		{
			name:               "maybeBest-diff-relay-lower-latency-trusted",
			curBestAddr:        peerRelayAddrQuality,
			trustBestAddrUntil: mono.Now().Add(1 * time.Hour),
			maybeBest:          peerRelayAddrQualityLowerLatencyDiffServer,
			wantBestAddr:       peerRelayAddrQualityLowerLatencyDiffServer,
		},
		{
			name:               "maybeBest-diff-relay-equal-latency-trusted",
			curBestAddr:        peerRelayAddrQuality,
			trustBestAddrUntil: mono.Now().Add(1 * time.Hour),
			maybeBest:          peerRelayAddrQualityEqualLatencyDiffServer,
			wantBestAddr:       peerRelayAddrQuality,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			de := &endpoint{
				c:                  &Conn{logf: func(msg string, args ...any) { return }},
				bestAddr:           tt.curBestAddr,
				trustBestAddrUntil: tt.trustBestAddrUntil,
			}
			de.udpRelayEndpointReady(tt.maybeBest)
			if de.bestAddr != tt.wantBestAddr {
				t.Errorf("de.bestAddr = %v, want %v", de.bestAddr, tt.wantBestAddr)
			}
		})
	}
}

func Test_endpoint_discoPingTimeout(t *testing.T) {
	expired := -1 * time.Hour
	valid := 1 * time.Hour
	directAddrA := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:7")}
	relayAddrA := epAddr{ap: netip.MustParseAddrPort("192.0.2.2:77")}
	relayAddrA.vni.Set(1)
	directAddrB := epAddr{ap: netip.MustParseAddrPort("192.0.2.3:7")}
	relayAddrB := epAddr{ap: netip.MustParseAddrPort("192.0.2.4:77")}
	relayAddrB.vni.Set(1)

	for _, tc := range []struct {
		name                string
		bestAddr            addrQuality
		trustBestAddrUntil  time.Duration
		pingTo              epAddr
		wantBestAddrCleared bool
	}{
		{
			name:                "relay-path-trust-expired",
			bestAddr:            addrQuality{epAddr: relayAddrA},
			trustBestAddrUntil:  expired,
			pingTo:              relayAddrA,
			wantBestAddrCleared: true,
		},
		{
			name:                "direct-udp-path-trust-expired",
			bestAddr:            addrQuality{epAddr: directAddrA},
			trustBestAddrUntil:  expired,
			pingTo:              directAddrA,
			wantBestAddrCleared: true,
		},
		{
			name:                "direct-udp-path-trust-valid",
			bestAddr:            addrQuality{epAddr: directAddrA},
			trustBestAddrUntil:  valid,
			pingTo:              directAddrA,
			wantBestAddrCleared: false,
		},
		{
			name:                "relay-path-trust-valid",
			bestAddr:            addrQuality{epAddr: relayAddrA},
			trustBestAddrUntil:  valid,
			pingTo:              relayAddrA,
			wantBestAddrCleared: false,
		},
		{
			name:                "ping-to-different-direct-addr-trust-expired",
			bestAddr:            addrQuality{epAddr: directAddrA},
			trustBestAddrUntil:  expired,
			pingTo:              directAddrB,
			wantBestAddrCleared: false,
		},
		{
			name:                "ping-to-different-relay-addr-trust-expired",
			bestAddr:            addrQuality{epAddr: relayAddrA},
			trustBestAddrUntil:  expired,
			pingTo:              relayAddrB,
			wantBestAddrCleared: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := mono.Now() // synctest to match this to the internal 'now'
				c := &Conn{
					logf: func(msg string, args ...any) {},
				}
				c.discoAtomic.Set(key.NewDisco())
				de := &endpoint{
					c:                  c,
					bestAddr:           tc.bestAddr,
					trustBestAddrUntil: now.Add(tc.trustBestAddrUntil),
					sentPing:           make(map[stun.TxID]sentPing),
				}
				txid := stun.NewTxID()
				timer := time.NewTimer(time.Hour)
				timer.Stop()
				de.sentPing[txid] = sentPing{
					to:      tc.pingTo,
					at:      now.Add(-100 * time.Millisecond),
					timer:   timer,
					purpose: pingDiscovery,
				}

				de.discoPingTimeout(txid)
				if tc.wantBestAddrCleared {
					if de.bestAddr.ap.IsValid() {
						t.Errorf("expected bestAddr to be cleared, but bestAddr.ap is valid: %v", de.bestAddr.ap)
					}
					if de.trustBestAddrUntil != 0 {
						t.Errorf("expected trustBestAddrUntil to be cleared, but got: %v", de.trustBestAddrUntil)
					}
				} else {
					if de.bestAddr != tc.bestAddr {
						t.Errorf("expected bestAddr to be unchanged, got: %v, want: %v", de.bestAddr, tc.bestAddr)
					}
				}
				if _, ok := de.sentPing[txid]; ok {
					t.Errorf("expected sentPing[txid] to be removed, but it still exists")
				}
			})
		})
	}
}

func Test_endpoint_sendDiscoPingsLocked_neverDirectUDP(t *testing.T) {
	directAddr := netip.MustParseAddrPort("192.0.2.1:7")
	for _, neverDirectUDP := range []bool{false, true} {
		t.Run(fmt.Sprintf("neverDirectUDP=%v", neverDirectUDP), func(t *testing.T) {
			prev := envknob.String("TS_DEBUG_NEVER_DIRECT_UDP")
			if neverDirectUDP {
				envknob.SetenvForTest(t, "TS_DEBUG_NEVER_DIRECT_UDP", "true")
			} else {
				envknob.SetenvForTest(t, "TS_DEBUG_NEVER_DIRECT_UDP", "")
			}
			t.Cleanup(func() { envknob.Setenv("TS_DEBUG_NEVER_DIRECT_UDP", prev) })
			now := mono.Now()
			c := &Conn{
				logf: func(msg string, args ...any) {},
			}
			c.discoAtomic.Set(key.NewDisco())
			de := &endpoint{
				c:             c,
				sentPing:      make(map[stun.TxID]sentPing),
				endpointState: make(map[netip.AddrPort]*endpointState),
			}
			de.updateDiscoKey(key.NewDisco().Public())
			de.endpointState[directAddr] = &endpointState{}
			de.sendDiscoPingsLocked(now, true)

			wantPing := !neverDirectUDP
			if gotPing := de.lastFullPing == now; gotPing != wantPing {
				t.Errorf("lastFullPing set = %v, want %v", gotPing, wantPing)
			}
			if gotPing := de.endpointState[directAddr].lastPing == now; gotPing != wantPing {
				t.Errorf("direct endpoint lastPing set = %v, want %v", gotPing, wantPing)
			}
		})
	}
}

func Test_endpoint_updateFromNodeAfterDiscoKeyChange(t *testing.T) {
	relayAddr := epAddr{ap: netip.MustParseAddrPort("192.0.2.2:77")}
	relayAddr.vni.Set(1)
	directAddr := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:7")}

	for _, tc := range []struct {
		name       string
		bestAddr   epAddr
		keyChanges bool
	}{
		{
			name:       "relay-bestaddr-key-changed",
			bestAddr:   relayAddr,
			keyChanges: true,
		},
		{
			name:       "direct-bestaddr-key-changed",
			bestAddr:   directAddr,
			keyChanges: true,
		},
		{
			name:       "relay-bestaddr-key-unchanged",
			bestAddr:   relayAddr,
			keyChanges: false,
		},
		{
			name:       "direct-bestaddr-key-unchanged",
			bestAddr:   directAddr,
			keyChanges: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := mono.Now()
			c := &Conn{
				logf: func(msg string, args ...any) {},
			}
			c.discoAtomic.Set(key.NewDisco())
			c.relayManager.hasPeerRelayServers.Store(true)

			oldKey := key.NewDisco().Public()
			de := &endpoint{
				c:                  c,
				publicKey:          key.NewNode().Public(),
				bestAddr:           addrQuality{epAddr: tc.bestAddr},
				trustBestAddrUntil: now.Add(time.Hour),
				sentPing:           make(map[stun.TxID]sentPing),
				endpointState:      make(map[netip.AddrPort]*endpointState),
				debugUpdates:       ringlog.New[EndpointChange](10),
			}
			de.lastUDPRelayPathDiscovery = mono.Now()
			de.disco.Store(&endpointDisco{controlKey: oldKey, controlShort: oldKey.ShortString()})

			incomingKey := oldKey
			if tc.keyChanges {
				incomingKey = key.NewDisco().Public()
			}
			nv := (&tailcfg.Node{
				ID:       1,
				Key:      key.NewNode().Public(),
				DiscoKey: incomingKey,
				HomeDERP: 1,
				Cap:      121, // capVerIsRelayCapable
			}).View()
			de.updateFromNode(nv, false, false)

			de.mu.Lock()
			got := de.wantUDPRelayPathDiscoveryLocked(now)
			de.mu.Unlock()
			if got != tc.keyChanges {
				t.Errorf("wantUDPRelayPathDiscoveryLocked = %v, want %v", got, tc.keyChanges)
			}
		})
	}
}

func Test_endpoint_handlePongConnLocked(t *testing.T) {
	goodLatency := 50 * time.Millisecond
	badLatency := 100 * time.Millisecond
	expired := -1 * time.Hour
	valid := 1 * time.Hour
	directAddrA := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:7")}
	directAddrB := epAddr{ap: netip.MustParseAddrPort("192.0.2.2:8")}
	derpAddr := epAddr{ap: netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 0)}

	for _, tc := range []struct {
		name               string
		bestAddr           addrQuality
		trustBestAddrUntil time.Duration
		pongFrom           epAddr
		pongLatency        time.Duration
		wantBestAddr       epAddr
	}{
		{
			name:               "better-latency-trust-valid",
			bestAddr:           addrQuality{epAddr: directAddrA, latency: badLatency},
			trustBestAddrUntil: valid,
			pongFrom:           directAddrB,
			pongLatency:        goodLatency,
			wantBestAddr:       directAddrB,
		},
		{
			name:               "worse-latency-trust-valid",
			bestAddr:           addrQuality{epAddr: directAddrA, latency: goodLatency},
			trustBestAddrUntil: valid,
			pongFrom:           directAddrB,
			pongLatency:        badLatency,
			wantBestAddr:       directAddrA,
		},
		{
			name:               "worse-latency-trust-expired",
			bestAddr:           addrQuality{epAddr: directAddrA, latency: goodLatency},
			trustBestAddrUntil: expired,
			pongFrom:           directAddrB,
			pongLatency:        badLatency,
			wantBestAddr:       directAddrB,
		},
		{
			name:               "same-path-trust-expired",
			bestAddr:           addrQuality{epAddr: directAddrA, latency: badLatency},
			trustBestAddrUntil: expired,
			pongFrom:           directAddrA,
			pongLatency:        goodLatency, // updated latency
			wantBestAddr:       directAddrA,
		},
		{
			name:               "derp-pong-trust-expired",
			bestAddr:           addrQuality{epAddr: directAddrA, latency: badLatency},
			trustBestAddrUntil: expired,
			pongFrom:           derpAddr,
			pongLatency:        goodLatency,
			wantBestAddr:       directAddrA,
		},
		{
			name:               "better-latency-trust-expired",
			bestAddr:           addrQuality{epAddr: directAddrA, latency: badLatency},
			trustBestAddrUntil: expired,
			pongFrom:           directAddrB,
			pongLatency:        goodLatency,
			wantBestAddr:       directAddrB,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := mono.Now() // synctest to match this to the internal 'now'
				pm := newPeerMap()
				c := &Conn{
					logf:    func(msg string, args ...any) {},
					peerMap: pm,
				}
				c.discoAtomic.Set(key.NewDisco())
				de := &endpoint{
					c:                  c,
					bestAddr:           tc.bestAddr,
					bestAddrAt:         now.Add(-5 * time.Minute),
					trustBestAddrUntil: now.Add(tc.trustBestAddrUntil),
					sentPing:           make(map[stun.TxID]sentPing),
					endpointState:      make(map[netip.AddrPort]*endpointState),
					debugUpdates:       ringlog.New[EndpointChange](10),
				}
				txid := stun.NewTxID()
				pong := &disco.Pong{
					TxID: txid,
					Src:  tc.pongFrom.ap,
				}
				timer := time.NewTimer(time.Hour)
				timer.Stop()
				de.sentPing[txid] = sentPing{
					to:      tc.pongFrom,
					at:      now.Add(-tc.pongLatency),
					timer:   timer,
					purpose: pingDiscovery,
				}
				if tc.pongFrom.ap.Addr() != tailcfg.DerpMagicIPAddr && !tc.pongFrom.vni.IsSet() {
					de.endpointState[tc.pongFrom.ap] = &endpointState{}
				}
				di := &discoInfo{
					discoKey:   key.NewDisco().Public(),
					discoShort: "test",
				}

				knownTxID := de.handlePongConnLocked(pong, di, tc.pongFrom)
				if !knownTxID {
					t.Errorf("expected knownTxID to be true, got false")
				}
				if de.bestAddr.epAddr != tc.wantBestAddr {
					t.Errorf("expected bestAddr.epAddr to be %v, got: %v", tc.wantBestAddr, de.bestAddr.epAddr)
				}
				if tc.pongFrom == tc.bestAddr.epAddr && de.bestAddr.latency-tc.pongLatency > 0 {
					t.Errorf("expected latency to be  %v, got: %v", tc.pongLatency, de.bestAddr.latency)
				}
				if tc.pongFrom != derpAddr && de.trustBestAddrUntil.Before(now) {
					t.Errorf("expected trustBestAddrUntil to be refreshed, but it's in the past: %v", de.trustBestAddrUntil)
				}
				if _, ok := de.sentPing[txid]; ok {
					t.Errorf("expected sentPing[txid] to be removed, but it still exists")
				}
			})
		})
	}
}

// TestUpdateFromNodeUsesControlKeyForComparison verifies that updateFromNode
// compares the netmap-provided disco key against the endpoint's control-learned
// key (keyFromControl), not the currently active key (key()).
func TestUpdateFromNodeUsesControlKeyForComparison(t *testing.T) {
	dk1 := key.NewDisco().Public() // initial control key
	dk2 := key.NewDisco().Public() // TSMP key

	tests := []struct {
		name           string
		netmapDiscoKey key.DiscoPublic
		wantControlKey key.DiscoPublic
		wantActiveKey  key.DiscoPublic
		wantTsmpActive bool
	}{
		{
			name:           "control_catches_up_to_tsmp_key",
			netmapDiscoKey: dk2,
			wantControlKey: dk2,
			wantActiveKey:  dk2,
			wantTsmpActive: true,
		},
		{
			name:           "unchanged_netmap_key_preserves_active",
			netmapDiscoKey: dk1,
			wantControlKey: dk1,
			wantActiveKey:  dk2,
			wantTsmpActive: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			de := &endpoint{c: &Conn{logf: func(msg string, args ...any) {}}}
			de.updateDiscoKey(dk1)
			de.updateTSMPDiscoKey(dk2)

			// Calls updateDiscoKey() internally and sets the endpoint `disco` field.
			de.updateFromNode(
				(&tailcfg.Node{Key: de.publicKey, DiscoKey: tt.netmapDiscoKey}).View(),
				false, false)

			epDisco := de.disco.Load()
			if got := epDisco.keyFromControl(); got != tt.wantControlKey {
				t.Errorf("keyFromControl: got %v, want %v", got, tt.wantControlKey)
			}
			if got := epDisco.tsmpActive; got != tt.wantTsmpActive {
				t.Errorf("tsmpActive: got %t, want %t", got, tt.wantTsmpActive)
			}
			if got := epDisco.key(); got != tt.wantActiveKey {
				t.Errorf("key(): got %v, want %v", got, tt.wantActiveKey)
			}
		})
	}
}

func TestSawDiscoKey(t *testing.T) {
	controlKey := key.NewDisco().Public()
	tsmpKey := key.NewDisco().Public()
	unknownKey := key.NewDisco().Public()
	controlKey2 := key.NewDisco().Public()

	tests := []struct {
		name           string
		initial        *endpointDisco
		seen           key.DiscoPublic
		hook           func(de *endpoint) // injected between Load and CAS; nil = no hook
		wantResult     bool
		wantNil        bool
		wantTsmpActive bool // checked only when initial != nil
		wantCalled     bool // whether changedActiveDisco should be called
	}{
		{
			name:       "nil-disco",
			initial:    nil,
			seen:       controlKey,
			wantResult: false,
			wantNil:    true,
		},
		{
			name:           "active-control-key-seen",
			initial:        &endpointDisco{controlKey: controlKey, tsmpKey: tsmpKey, tsmpActive: false},
			seen:           controlKey,
			wantResult:     true,
			wantTsmpActive: false,
		},
		{
			name:           "active-tsmp-key-seen",
			initial:        &endpointDisco{controlKey: controlKey, tsmpKey: tsmpKey, tsmpActive: true},
			seen:           tsmpKey,
			wantResult:     true,
			wantTsmpActive: true,
		},
		{
			name:           "inactive-tsmp-key-seen-swaps-to-tsmp-active",
			initial:        &endpointDisco{controlKey: controlKey, tsmpKey: tsmpKey, tsmpActive: false},
			seen:           tsmpKey,
			wantResult:     true,
			wantTsmpActive: true,
			wantCalled:     true,
		},
		{
			name:           "inactive-control-key-seen-swaps-to-control-active",
			initial:        &endpointDisco{controlKey: controlKey, tsmpKey: tsmpKey, tsmpActive: true},
			seen:           controlKey,
			wantResult:     true,
			wantTsmpActive: false,
			wantCalled:     true,
		},
		{
			name:           "unknown-key",
			initial:        &endpointDisco{controlKey: controlKey, tsmpKey: tsmpKey, tsmpActive: false},
			seen:           unknownKey,
			wantResult:     false,
			wantTsmpActive: false,
		},
		{
			name:           "only-control-key-seen",
			initial:        &endpointDisco{controlKey: controlKey},
			seen:           controlKey,
			wantResult:     true,
			wantTsmpActive: false,
		},
		{
			name:           "only-tsmp-key-seen",
			initial:        &endpointDisco{tsmpKey: tsmpKey, tsmpActive: true},
			seen:           tsmpKey,
			wantResult:     true,
			wantTsmpActive: true,
		},
		{
			// Hook fires once and replaces the struct (same tsmpKey, different controlKey),
			// forcing the first CAS to fail. The retry should still find tsmpKey as the
			// inactive key and succeed.
			name:    "CAS-retry-on-concurrent-update",
			initial: &endpointDisco{controlKey: controlKey, tsmpKey: tsmpKey, tsmpActive: false},
			seen:    tsmpKey,
			hook: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: controlKey2,
					tsmpKey:    tsmpKey,
					tsmpActive: false,
				})
			},
			wantResult:     true,
			wantTsmpActive: true,
			wantCalled:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			de := &endpoint{c: &Conn{logf: func(msg string, args ...any) {}}}
			if tt.initial != nil {
				de.disco.Store(tt.initial)
			}

			if tt.wantCalled {
				de.trustBestAddrUntil = mono.Now().Add(time.Hour)
			}

			hookFired := false
			if tt.hook != nil {
				sawDiscoKeyTestHook = func() {
					if !hookFired {
						hookFired = true
						tt.hook(de)
					}
				}
				t.Cleanup(func() { sawDiscoKeyTestHook = nil })
			}

			epDisco, got := de.checkAndUpdateDiscoKey(tt.seen)

			if got != tt.wantResult {
				t.Errorf("sawDiscoKey().seen = %v, want %v", got, tt.wantResult)
			}
			if tt.wantNil && epDisco != nil {
				t.Errorf("sawDiscoKey().epDisco = %v, want %v", epDisco, nil)
			}
			if tt.hook != nil && !hookFired {
				t.Error("test hook was never called; CAS retry path not exercised")
			}
			if tt.initial != nil {
				if active := de.disco.Load(); active.tsmpActive != tt.wantTsmpActive {
					t.Errorf("after call: tsmpActive = %v, want %v", active.tsmpActive, tt.wantTsmpActive)
				}
			}
			if tt.wantCalled && de.trustBestAddrUntil != 0 {
				t.Errorf("de.trustBedstAddrUntil expected to be 0, got %d", de.trustBestAddrUntil)
			}
		})
	}
}

func TestUpdateDiscoKey(t *testing.T) {
	dk1 := key.NewDisco().Public()
	dk2 := key.NewDisco().Public()
	dk3 := key.NewDisco().Public()
	zero := key.DiscoPublic{}

	tests := []struct {
		name           string
		setup          func(de *endpoint)
		newKey         key.DiscoPublic
		wantChanged    bool
		wantActiveKey  key.DiscoPublic
		wantTsmpActive bool
		wantTSMPKey    key.DiscoPublic
	}{
		{
			name:          "first-key-set",
			newKey:        dk1,
			wantChanged:   true,
			wantActiveKey: dk1,
		},
		{
			name: "same-control-key-no-change",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{controlKey: dk1, controlShort: dk1.ShortString()})
			},
			newKey:        dk1,
			wantChanged:   false,
			wantActiveKey: dk1,
		},
		{
			name: "control-key-rotates-while-control-active",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{controlKey: dk1, controlShort: dk1.ShortString()})
			},
			newKey:        dk2,
			wantChanged:   true,
			wantActiveKey: dk2,
		},
		{
			name: "control-key-rotates-while-tsmp-active",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: dk1, controlShort: dk1.ShortString(),
					tsmpKey: dk2, tsmpShort: dk2.ShortString(),
					tsmpActive: true,
				})
			},
			newKey:         dk3,
			wantChanged:    true,
			wantActiveKey:  dk2,
			wantTsmpActive: true,
			wantTSMPKey:    dk2,
		},
		{
			name: "control-key-matches-active-tsmp-key",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: dk1, controlShort: dk1.ShortString(),
					tsmpKey: dk2, tsmpShort: dk2.ShortString(),
					tsmpActive: true,
				})
			},
			newKey:         dk2,
			wantChanged:    true,
			wantActiveKey:  dk2,
			wantTsmpActive: true,
			wantTSMPKey:    dk2,
		},
		{
			// Control and the active TSMP key are the same key. A later
			// control rotation is a peer restart: prefer the new control
			// key and keep the retired TSMP material.
			name: "equal-control-and-tsmp-key-rotates",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: dk1, controlShort: dk1.ShortString(),
					tsmpKey: dk1, tsmpShort: dk1.ShortString(),
					tsmpActive: true,
				})
			},
			newKey:        dk2,
			wantChanged:   true,
			wantActiveKey: dk2,
			wantTSMPKey:   dk1,
		},
		{
			name: "control-key-cleared-tsmp-present",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: dk1, controlShort: dk1.ShortString(),
					tsmpKey: dk2, tsmpShort: dk2.ShortString(),
					tsmpActive: false,
				})
			},
			newKey:         zero,
			wantChanged:    true,
			wantActiveKey:  dk2,
			wantTsmpActive: true,
			wantTSMPKey:    dk2,
		},
		{
			name: "control-key-cleared-no-tsmp",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{controlKey: dk1, controlShort: dk1.ShortString()})
			},
			newKey:        zero,
			wantChanged:   true,
			wantActiveKey: zero,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			de := &endpoint{c: &Conn{logf: func(msg string, args ...any) {}}}
			if tt.setup != nil {
				tt.setup(de)
			}

			if got := de.updateDiscoKey(tt.newKey); got != tt.wantChanged {
				t.Errorf("expected de.updateDiscoKey()=%t, got %t", tt.wantChanged, got)
			}
			gotDisco := de.disco.Load()
			if got := gotDisco.key(); got != tt.wantActiveKey {
				t.Errorf("active key: got %v, want %v", got, tt.wantActiveKey)
			}
			if got := gotDisco.tsmpIsActive(); got != tt.wantTsmpActive {
				t.Errorf("tsmpActive: got %t, want %t", got, tt.wantTsmpActive)
			}
			if got := gotDisco.keyFromTSMP(); got != tt.wantTSMPKey {
				t.Errorf("tsmp key: got %v, want %v", got, tt.wantTSMPKey)
			}
		})
	}
}

func TestUpdateTSMPDiscoKey(t *testing.T) {
	dk1 := key.NewDisco().Public()
	dk2 := key.NewDisco().Public()
	dk3 := key.NewDisco().Public()
	zero := key.DiscoPublic{}

	tests := []struct {
		name          string
		setup         func(de *endpoint)
		newKey        key.DiscoPublic
		wantChanged   bool
		wantActiveKey key.DiscoPublic
	}{
		{
			name:          "first-tsmp-key-set",
			newKey:        dk1,
			wantChanged:   true,
			wantActiveKey: dk1,
		},
		{
			name: "same-tsmp-key-no-change",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{tsmpKey: dk1, tsmpShort: dk1.ShortString(), tsmpActive: true})
			},
			newKey:        dk1,
			wantChanged:   false,
			wantActiveKey: dk1,
		},
		{
			name: "tsmp-key-rotates-while-tsmp-active",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{tsmpKey: dk1, tsmpShort: dk1.ShortString(), tsmpActive: true})
			},
			newKey:        dk2,
			wantChanged:   true,
			wantActiveKey: dk2,
		},
		{
			name: "tsmp-key-set-while-tsmp-active",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: dk1, controlShort: dk1.ShortString(), tsmpActive: true,
					tsmpKey: dk2, tsmpShort: dk2.ShortString(),
				})
			},
			newKey:        dk3,
			wantChanged:   true,
			wantActiveKey: dk3,
		},
		{
			name: "tsmp-key-cleared-control-present",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{
					controlKey: dk1, controlShort: dk1.ShortString(),
					tsmpKey: dk2, tsmpShort: dk2.ShortString(),
					tsmpActive: true,
				})
			},
			newKey:        zero,
			wantChanged:   true,
			wantActiveKey: dk1,
		},
		{
			name: "tsmp-key-cleared-no-control",
			setup: func(de *endpoint) {
				de.disco.Store(&endpointDisco{tsmpKey: dk2, tsmpShort: dk2.ShortString(), tsmpActive: true})
			},
			newKey:        zero,
			wantChanged:   true,
			wantActiveKey: zero,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			de := &endpoint{c: &Conn{logf: func(msg string, args ...any) {}}}
			if tt.setup != nil {
				tt.setup(de)
			}

			if got := de.updateTSMPDiscoKey(tt.newKey); got != tt.wantChanged {
				t.Errorf("expected de.updateDiscoKey()=%t, got %t", tt.wantChanged, got)
			}
			if got := de.disco.Load().key(); got != tt.wantActiveKey {
				t.Errorf("active key: got %v, want %v", got, tt.wantActiveKey)
			}
		})
	}
}

// TestUpdateFromNodeChangedActiveDisco verifies that updateFromNode resets
// trustBestAddrUntil (via changedActiveDisco) when the control disco key
// changes, and leaves it untouched when the key is unchanged.
func TestUpdateFromNodeChangedActiveDisco(t *testing.T) {
	dk1 := key.NewDisco().Public()
	dk2 := key.NewDisco().Public()

	tests := []struct {
		name           string
		initial        *endpointDisco
		netmapKey      key.DiscoPublic
		wantCalled     bool
		wantActiveKey  key.DiscoPublic
		wantTsmpActive bool
	}{
		{
			name:          "control-key-changes-fires",
			initial:       &endpointDisco{controlKey: dk1, controlShort: dk1.ShortString()},
			netmapKey:     dk2,
			wantCalled:    true,
			wantActiveKey: dk2,
		},
		{
			name:          "control-key-unchanged-no-fire",
			initial:       &endpointDisco{controlKey: dk1, controlShort: dk1.ShortString()},
			netmapKey:     dk1,
			wantCalled:    false,
			wantActiveKey: dk1,
		},
		{
			// Control and the active TSMP key match, then control rotates.
			// updateFromNode must follow that new key and drop discovery trust.
			name: "equal-tsmp-active-rotates-fires",
			initial: &endpointDisco{
				controlKey: dk1, controlShort: dk1.ShortString(),
				tsmpKey: dk1, tsmpShort: dk1.ShortString(),
				tsmpActive: true,
			},
			netmapKey:     dk2,
			wantCalled:    true,
			wantActiveKey: dk2,
		},
		{
			name: "equal-tsmp-active-unchanged-no-fire",
			initial: &endpointDisco{
				controlKey: dk1, controlShort: dk1.ShortString(),
				tsmpKey: dk1, tsmpShort: dk1.ShortString(),
				tsmpActive: true,
			},
			netmapKey:      dk1,
			wantCalled:     false,
			wantActiveKey:  dk1,
			wantTsmpActive: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			de := &endpoint{c: &Conn{logf: func(string, ...any) {}}}
			de.disco.Store(tt.initial)

			// Set a future trustBestAddrUntil so we can detect if it was zeroed.
			de.trustBestAddrUntil = mono.Now().Add(time.Hour)
			before := de.trustBestAddrUntil

			de.updateFromNode(
				(&tailcfg.Node{Key: de.publicKey, DiscoKey: tt.netmapKey}).View(),
				false, false)

			addrUntil := de.trustBestAddrUntil
			if tt.wantCalled && addrUntil != 0 {
				t.Errorf("trustBestAddrUntil not reset: got %v, want 0", addrUntil)
			}
			if !tt.wantCalled && addrUntil != before {
				t.Errorf("trustBestAddrUntil unexpectedly changed from %v to %v", before, addrUntil)
			}
			gotDisco := de.disco.Load()
			if got := gotDisco.key(); got != tt.wantActiveKey {
				t.Errorf("active key: got %v, want %v", got, tt.wantActiveKey)
			}
			if got := gotDisco.tsmpIsActive(); got != tt.wantTsmpActive {
				t.Errorf("tsmpActive: got %t, want %t", got, tt.wantTsmpActive)
			}
		})
	}
}

func TestChangedActiveDiscoLocked(t *testing.T) {
	t.Run("resets-trustBestAddrUntil", func(t *testing.T) {
		de := &endpoint{c: &Conn{}}
		de.trustBestAddrUntil = mono.Now().Add(time.Hour)
		de.mu.Lock()
		de.changedActiveDiscoLocked()
		de.mu.Unlock()
		if de.trustBestAddrUntil != 0 {
			t.Errorf("trustBestAddrUntil not reset to zero, got %v", de.trustBestAddrUntil)
		}
	})

	t.Run("invalidates-disco-path-fields", func(t *testing.T) {
		de := &endpoint{c: &Conn{}}
		de.lastSendExt = mono.Now()
		de.lastFullPing = mono.Now()
		de.lastUDPRelayPathDiscovery = mono.Now()
		de.isWireguardOnly = true // avoid sentPing iteration, which requires a relay manager
		de.mu.Lock()
		de.changedActiveDiscoLocked()
		de.mu.Unlock()
		if de.lastSendExt != 0 {
			t.Error("lastSendExt not reset to zero")
		}
		if de.lastFullPing != 0 {
			t.Error("lastFullPing not reset to zero")
		}
		if de.lastUDPRelayPathDiscovery != 0 {
			t.Error("lastUDPRelayPathDiscovery not reset to zero")
		}
	})
}

// progressTestAsk is the type of Options.DirectPathProgress.
type progressTestAsk = func(peer key.NodePublic, sentAfter time.Time) (sentAt, recvAt time.Time, ok bool)

// progressTestRelay is a DERP home address for a progress test's peer.
var progressTestRelay = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)

// progressTestPair is an accepted-looking pair: sent sentAge ago and
// acknowledged recvAge ago.
func progressTestPair(sentAge, recvAge time.Duration) (sentAt, recvAt time.Time, ok bool) {
	now := time.Now()
	return now.Add(-sentAge), now.Add(-recvAge), true
}

// progressTestEndpoint is recoveryTestEndpoint with ask as
// Options.DirectPathProgress and its silence window already 1 s old, so that a
// pair received now extends it. Every publication is appended to the returned
// slice; read it with de.mu held. It runs inside a synctest bubble.
func progressTestEndpoint(t *testing.T, recovery bool, ask progressTestAsk) (*Conn, *endpoint, *[]DirectPath) {
	t.Helper()
	published := new([]DirectPath)
	c, de := recoveryTestEndpointOptions(t, Options{
		DirectPathRecovery: recovery,
		DirectPathFunc:     func(_ key.NodePublic, p DirectPath) { *published = append(*published, p) },
		DirectPathProgress: ask,
	}, idlePacketListener{})
	time.Sleep(time.Second)
	return c, de, published
}

// progressTestTime is when a progress test's caller sent the packet whose
// acknowledgment it reports as arriving whenever it is asked.
type progressTestTime struct{ at atomic.Value }

func (s *progressTestTime) sendNow() { s.at.Store(time.Now()) }

func (s *progressTestTime) acknowledged(key.NodePublic, time.Time) (sentAt, recvAt time.Time, ok bool) {
	sentAt, ok = s.at.Load().(time.Time)
	return sentAt, time.Now(), ok
}

// A trusted direct path whose pongs stop stays trusted while acknowledged data
// keeps arriving on it, and only then.
func TestDirectPathProgress(t *testing.T) {
	recoveryTestTimeouts(t)

	t.Run("keeps-a-path-without-pongs", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			var stopped atomic.Bool
			var de *endpoint
			_, de, published := progressTestEndpoint(t, true,
				func(peer key.NodePublic, _ time.Time) (time.Time, time.Time, bool) {
					if peer != de.publicKey {
						t.Errorf("asked about %v, want %v", peer.ShortString(), de.publicKey.ShortString())
					}
					sentAt, recvAt, _ := progressTestPair(100*time.Millisecond, 50*time.Millisecond)
					return sentAt, recvAt, !stopped.Load()
				})
			de.mu.Lock()
			best, confirmed := de.bestAddr, de.bestAddrAt
			de.mu.Unlock()

			de.heartbeat()
			de.mu.Lock()
			if want := mono.Now().Add(directPathSilenceWindow - 50*time.Millisecond); de.liveUntil != want {
				t.Errorf("window ends %v after the pair, want 2.5s after its receipt", de.liveUntil.Sub(mono.Now()))
			}
			de.mu.Unlock()
			// Past the silence window and the 6.5 s trust bound, with no pong.
			for i := range 20 {
				time.Sleep(500 * time.Millisecond)
				synctest.Wait()
				de.mu.Lock()
				trusted, addr, at := de.directTrustedLocked(mono.Now()), de.bestAddr, de.bestAddrAt
				de.mu.Unlock()
				if !trusted || addr != best || at != confirmed {
					t.Fatalf("after %v: trusted=%t best=%v confirmed moved=%t, want the same trusted path",
						time.Duration(i+1)*500*time.Millisecond, trusted, addr, at != confirmed)
				}
			}
			de.mu.Lock()
			if len(*published) == 0 {
				t.Error("an extended path was never published")
			}
			for _, p := range *published {
				if p.Addr != best.ap || p.Disco != recoveryTestDisco || !p.FromProgress || p.Changed || p.Latency != 0 {
					t.Fatalf("published %+v, want the same address from progress, unchanged, no latency", p)
				}
			}
			de.mu.Unlock()

			stopped.Store(true)
			time.Sleep(directPathSilenceWindow + 200*time.Millisecond)
			synctest.Wait()
			de.mu.Lock()
			defer de.mu.Unlock()
			if n := len(*published); n == 0 || (*published)[n-1].Addr.IsValid() || de.directTrustedLocked(mono.Now()) {
				t.Errorf("2.7s after the last pair: published %+v, want a clear last", *published)
			}
		})
	})

	// Each row changes one thing while the caller is asked, or returns one bad
	// pair, so that only its own gate can refuse.
	sent, recv := 100*time.Millisecond, 50*time.Millisecond
	for _, tt := range []struct {
		name             string
		change           func(de *endpoint, now mono.Time)
		wait             time.Duration // slept after change, with no lock held
		sentAge, recvAge time.Duration
		accepted         bool
	}{
		{name: "nothing-wrong", sentAge: sent, recvAge: recv, accepted: true},
		{name: "removed", change: func(de *endpoint, _ mono.Time) { de.removed = true }, sentAge: sent, recvAge: recv},
		{name: "expired", change: func(de *endpoint, _ mono.Time) { de.expired = true }, sentAge: sent, recvAge: recv},
		{
			name: "closing", change: func(de *endpoint, _ mono.Time) { de.c.closing.Store(true) },
			sentAge: sent, recvAge: recv,
		},
		{
			name: "trust-ended", change: func(de *endpoint, now mono.Time) { de.trustBestAddrUntil = now },
			sentAge: sent, recvAge: recv,
		},
		{
			name: "window-over-before-its-expiry-ran",
			change: func(de *endpoint, _ mono.Time) {
				de.stopHeartbeatLocked()
				de.livenessTimer.Stop()
			},
			wait: 2 * time.Second, sentAge: sent, recvAge: recv,
		},
		{
			name:    "sent-before-the-address",
			change:  func(de *endpoint, now mono.Time) { de.bestAddrSince = now.Add(-recv) },
			sentAge: sent, recvAge: recv,
		},
		{
			name:    "sent-before-the-episode",
			change:  func(de *endpoint, now mono.Time) { de.freshAfter = now.Add(-recv) },
			sentAge: sent, recvAge: recv,
		},
		{
			name:    "sent-before-another-route",
			change:  func(de *endpoint, now mono.Time) { de.lastNonBestIOAt = now.Add(-recv) },
			sentAge: sent, recvAge: recv,
		},
		{
			name:    "sent-15s-ago",
			change:  func(de *endpoint, now mono.Time) { de.bestAddrSince = now.Add(-20 * time.Second) },
			sentAge: directPathLateReplyHorizon, recvAge: recv,
		},
		{
			name:    "no-endpoint-state",
			change:  func(de *endpoint, _ mono.Time) { delete(de.endpointState, de.bestAddr.ap) },
			sentAge: sent, recvAge: recv,
		},
		{name: "no-newer-than-the-window", sentAge: 1200 * time.Millisecond, recvAge: 1100 * time.Millisecond},
		{name: "sent-after-its-receipt", sentAge: 10 * time.Millisecond, recvAge: recv},
		{name: "acknowledged-in-the-future", sentAge: sent, recvAge: -time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				var de *endpoint
				asks := 0
				c, de, published := progressTestEndpoint(t, true,
					func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
						asks++
						// Both locks are free here, or this deadlocks.
						de.c.mu.Lock()
						de.mu.Lock()
						if tt.change != nil {
							tt.change(de, mono.Now())
						}
						de.mu.Unlock()
						de.c.mu.Unlock()
						time.Sleep(tt.wait)
						return progressTestPair(tt.sentAge, tt.recvAge)
					})
				defer c.closing.Store(false) // the closing row's Conn still has to close
				de.mu.Lock()
				was := de.liveUntil
				de.mu.Unlock()
				de.heartbeat()
				de.mu.Lock()
				defer de.mu.Unlock()
				extended := de.liveUntil == mono.Now().Add(directPathSilenceWindow-tt.recvAge)
				switch {
				case asks != 1:
					t.Errorf("asked %d times, want 1", asks)
				case tt.accepted && (!extended || len(*published) != 1):
					t.Errorf("accepted pair: extended=%t published=%d, want true and 1", extended, len(*published))
				case !tt.accepted && (len(*published) != 0 || !de.lastProofAt.IsZero() || de.liveUntil != was):
					t.Errorf("refused pair: published=%d proof=%t window moved by %v, want nothing",
						len(*published), !de.lastProofAt.IsZero(), de.liveUntil.Sub(was))
				default: // as the row expects
				}
			})
		})
	}

	t.Run("refuses-no-pair", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			var sentAt, recvAt time.Time
			ok := false
			_, de, published := progressTestEndpoint(t, true,
				func(key.NodePublic, time.Time) (time.Time, time.Time, bool) { return sentAt, recvAt, ok })
			de.pollDirectPathProgress(time.Time{}) // no pair
			ok = true
			de.pollDirectPathProgress(time.Time{}) // unset times
			de.mu.Lock()
			defer de.mu.Unlock()
			if len(*published) != 0 || !de.lastProofAt.IsZero() {
				t.Errorf("published=%d, want nothing accepted", len(*published))
			}
		})
	})

	// The floor is the newest of the bounds, so a caller with several
	// connections can skip one whose newest send is too old.
	t.Run("floor-skips-a-connection-sent-too-long-ago", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			const route = 200 * time.Millisecond
			connections := []struct{ sentAge, recvAge time.Duration }{
				{sentAge: 300 * time.Millisecond, recvAge: 10 * time.Millisecond}, // newest receipt, sent too long ago
				{sentAge: 100 * time.Millisecond, recvAge: 40 * time.Millisecond},
			}
			var floor time.Time
			_, de, _ := progressTestEndpoint(t, true,
				func(_ key.NodePublic, sentAfter time.Time) (sentAt, recvAt time.Time, ok bool) {
					floor = sentAfter
					for _, conn := range connections {
						sent, recv, _ := progressTestPair(conn.sentAge, conn.recvAge)
						if sent.After(sentAfter) && recv.After(recvAt) {
							sentAt, recvAt, ok = sent, recv, true
						}
					}
					return sentAt, recvAt, ok
				})
			de.mu.Lock()
			de.lastNonBestIOAt = mono.Now().Add(-route)
			de.mu.Unlock()
			de.heartbeat()
			if want := time.Now().Add(-route); !floor.Equal(want) {
				t.Errorf("floor is %v before the tick, want %v", time.Since(floor), route)
			}
			de.mu.Lock()
			defer de.mu.Unlock()
			if want := mono.Now().Add(directPathSilenceWindow - 40*time.Millisecond); de.liveUntil != want {
				t.Errorf("window ends in %v, want the second receipt plus 2.5s", de.liveUntil.Sub(mono.Now()))
			}
		})
	})

	t.Run("asks-only-for-a-suspect-trusted-path", func(t *testing.T) {
		for _, tt := range []struct {
			name     string
			recovery bool
			change   func(de *endpoint, now mono.Time)
			asks     int
		}{
			{name: "suspect", recovery: true, asks: 1},
			{name: "answering", recovery: true, change: func(de *endpoint, now mono.Time) { de.bestAddrAt = now }},
			{name: "untrusted", recovery: true, change: func(de *endpoint, now mono.Time) {
				de.trustBestAddrUntil = now
			}},
			{name: "recovery-off", change: func(de *endpoint, now mono.Time) { de.lastSendExt = now }},
		} {
			t.Run(tt.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					recoveryTestClock()
					asks := 0
					_, de, _ := progressTestEndpoint(t, tt.recovery,
						func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
							asks++
							return time.Time{}, time.Time{}, false
						})
					if tt.change != nil {
						de.mu.Lock()
						tt.change(de, mono.Now())
						de.mu.Unlock()
					}
					de.heartbeat()
					if asks != tt.asks {
						t.Errorf("asked %d times, want %d", asks, tt.asks)
					}
				})
			})
		}
	})

	// A ping from a known address while the path is silent gets a ping back. That
	// address is not better here, so its reply takes the path over only once a
	// call made since the path went silent has returned, and not if that call
	// brings acknowledged data. Data arrives here until it stops, and every later
	// call is held.
	for _, tt := range []struct {
		name  string
		acked bool
	}{
		{"a-silent-path-gives-way-to-the-address-that-pings", false},
		{"acknowledged-data-keeps-a-path-against-another-address", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				var stopped atomic.Bool
				release := make(chan struct{})
				_, de, _ := progressTestEndpoint(t, true,
					func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
						ok := true
						if stopped.Load() {
							<-release
							ok = tt.acked
						}
						sentAt, recvAt, _ := progressTestPair(100*time.Millisecond, 50*time.Millisecond)
						return sentAt, recvAt, ok
					})
				de.pollDirectPathProgress(time.Time{}) // answered before the silence
				stopped.Store(true)
				other := netip.MustParseAddrPort("192.0.2.2:5678")
				de.mu.Lock()
				best := de.bestAddr.ap
				de.endpointState[other] = &endpointState{index: 1}
				de.mu.Unlock()
				time.Sleep(800 * time.Millisecond) // past the silence threshold, inside the window
				at := mono.Now()
				de.addCandidateEndpoint(other, stun.NewTxID())
				time.Sleep(50 * time.Millisecond) // the round trip of the path in use
				synctest.Wait()
				var back []stun.TxID
				de.mu.Lock()
				for tx, sp := range de.sentPing {
					if sp.to.ap == other && sp.at == at {
						back = append(back, tx)
					}
				}
				de.mu.Unlock()
				if len(back) != 1 {
					t.Fatalf("%d pings back to the address that pinged, want 1", len(back))
				}
				recoveryTestDeliver(de, back[0], other, recoveryTestDisco)
				inUse := func() netip.AddrPort {
					synctest.Wait()
					de.mu.Lock()
					defer de.mu.Unlock()
					return de.bestAddr.ap
				}
				if got := inUse(); got != best {
					t.Errorf("best=%v with the call still held, want %v", got, best)
				}
				close(release)
				want := other
				if tt.acked {
					want = best
				}
				if got := inUse(); got != want {
					t.Errorf("best=%v once the call returned, want %v", got, want)
				}
			})
		})
	}

	// A reply to a ping that left while acknowledged data still arrived does not
	// count, even once a later call has returned with nothing newer.
	t.Run("a-reply-to-a-ping-sent-while-data-arrived-keeps-the-path", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			var stopped atomic.Bool
			_, de, _ := progressTestEndpoint(t, true,
				func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
					sentAt, recvAt, _ := progressTestPair(100*time.Millisecond, 50*time.Millisecond)
					return sentAt, recvAt, !stopped.Load()
				})
			de.pollDirectPathProgress(time.Time{})
			stopped.Store(true)
			other := netip.MustParseAddrPort("192.0.2.2:5678")
			de.mu.Lock()
			best := de.bestAddr.ap
			de.endpointState[other] = &endpointState{index: 1}
			de.mu.Unlock()
			tx := recoveryTestInject(de, sentPing{to: epAddr{ap: other}, at: mono.Now(), purpose: pingDiscovery})
			time.Sleep(800 * time.Millisecond)
			de.pollDirectPathProgress(time.Time{})
			recoveryTestDeliver(de, tx, other, recoveryTestDisco)
			synctest.Wait()
			de.mu.Lock()
			defer de.mu.Unlock()
			if de.bestAddr.ap != best {
				t.Errorf("best=%v after that reply, want %v", de.bestAddr.ap, best)
			}
		})
	})

	// Events that arrive while the call that one of them started is held start no
	// other, and one more call follows it.
	t.Run("events-start-one-call-at-a-time", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			recoveryTestClock()
			var calls atomic.Int32
			release := make(chan struct{})
			_, de, _ := progressTestEndpoint(t, true,
				func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
					calls.Add(1)
					<-release
					return time.Time{}, time.Time{}, false
				})
			synctest.Wait()
			ticks := calls.Load() // the probe ticks' own calls so far
			for port := range uint16(3) {
				de.addCandidateEndpoint(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), 5000+port), stun.NewTxID())
			}
			de.handleCallMeMaybe(&disco.CallMeMaybe{})
			synctest.Wait()
			if got := calls.Load() - ticks; got != 1 {
				t.Errorf("%d calls for four events with the first held, want 1", got)
			}
			close(release)
			synctest.Wait()
			if got := calls.Load() - ticks; got != 2 {
				t.Errorf("%d calls for four events once it returned, want 2", got)
			}
		})
	})
}

// While the path is still trusted, a packet that came or went another way makes
// a pair sent before it prove nothing about the direct path.
func TestDirectPathProgressRelayedOverlap(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, route := range []string{"received-by-relay", "sent-by-relay"} {
		t.Run(route, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				var sent progressTestTime
				c, de, published := progressTestEndpoint(t, true, sent.acknowledged)
				de.mu.Lock()
				de.derpAddr = progressTestRelay
				was := de.liveUntil
				de.mu.Unlock()

				sent.sendNow()
				time.Sleep(10 * time.Millisecond)
				if route == "received-by-relay" {
					progressTestRelayReceive(t, c, de)
				} else if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, true); err != nil {
					t.Fatal(err) // a handshake retry, mirrored to the relay
				}
				time.Sleep(10 * time.Millisecond)
				de.pollDirectPathProgress(time.Time{})
				de.mu.Lock()
				if !de.directTrustedLocked(mono.Now()) || de.liveUntil != was || len(*published) != 0 {
					t.Errorf("pair sent before the %s packet: window moved by %v published=%d, want nothing",
						route, de.liveUntil.Sub(was), len(*published))
				}
				de.mu.Unlock()

				sent.sendNow()
				time.Sleep(10 * time.Millisecond)
				de.pollDirectPathProgress(time.Time{})
				de.mu.Lock()
				defer de.mu.Unlock()
				if want := mono.Now().Add(directPathSilenceWindow); de.liveUntil != want {
					t.Errorf("pair sent after it: window ends in %v, want 2.5s", de.liveUntil.Sub(mono.Now()))
				}
			})
		})
	}
}

// progressTestRelayReceive delivers one data packet from de's peer through the
// DERP receive function of c's bind, which it opens.
func progressTestRelayReceive(t *testing.T, c *Conn, de *endpoint) {
	t.Helper()
	if _, _, err := c.bind.Open(0); err != nil {
		t.Fatal(err)
	}
	data := []byte{0x40, 0, 0, 0}
	c.derpRecvCh <- derpReadResult{
		regionID: 1, n: len(data), src: de.publicKey,
		copyBuf: func(dst []byte) int { return copy(dst, data) },
	}
	var packets [1]wgconn.ReceivedPacket
	if n, err := c.bind.receiveDERP(make([]byte, 64), packets[:]); n != 1 || err != nil {
		t.Fatalf("receiveDERP = %d, %v, want 1 packet", n, err)
	}
}

// After a path that progress kept has lapsed, the timeout of a ping sent before
// the last accepted pair leaves the best address for the recovery.
func TestDirectPathProgressLateTimeout(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		_, de, _ := progressTestEndpoint(t, true, func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
			return progressTestPair(10*time.Millisecond, 0)
		})
		de.mu.Lock()
		best := de.bestAddr
		de.mu.Unlock()
		ping := func() stun.TxID {
			return recoveryTestInject(de, sentPing{to: best.epAddr, at: mono.Now(), purpose: pingHeartbeat})
		}

		before := ping()
		time.Sleep(20 * time.Millisecond)
		de.pollDirectPathProgress(time.Time{})
		time.Sleep(directPathSilenceWindow + 100*time.Millisecond)
		synctest.Wait()
		de.mu.Lock()
		lapsed := !de.directTrustedLocked(mono.Now()) && de.liveUntil.IsZero()
		de.mu.Unlock()
		if !lapsed {
			t.Fatal("the path did not lapse")
		}
		de.discoPingTimeout(before)
		if got := recoveryTestLivenessState(de).bestAddr; got != best {
			t.Fatalf("ping sent before the last pair timed out: best=%v, want %v kept", got, best)
		}
		// A ping sent since does say the address is gone.
		after := ping()
		de.discoPingTimeout(after)
		if got := recoveryTestLivenessState(de).bestAddr; got.ap.IsValid() {
			t.Errorf("ping sent after the last pair timed out: best=%v, want cleared", got)
		}
	})
}

// A new disco key on the same address starts over: the address validates under
// it, and a pair sent before the change still proves nothing.
func TestDirectPathProgressAfterDiscoKeyChange(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		var sent progressTestTime
		c, de, _ := progressTestEndpoint(t, true, sent.acknowledged)
		addr, newDisco := de.bestAddr.ap, key.NewDisco().Public()

		sent.sendNow()
		time.Sleep(10 * time.Millisecond)
		c.mu.Lock()
		c.upsertPeerLocked(publishTestNode(de, newDisco, addr), debugFlags{}, 1)
		c.mu.Unlock()
		tx := recoveryTestInject(de, sentPing{to: epAddr{ap: addr}, at: mono.Now(), purpose: pingDiscovery})
		if !recoveryTestDeliver(de, tx, addr, newDisco) {
			t.Fatal("pong under the new key did not match")
		}
		time.Sleep(time.Second)
		de.mu.Lock()
		was := de.liveUntil
		trusted := de.directTrustedLocked(mono.Now())
		de.mu.Unlock()
		if !trusted {
			t.Fatal("the address did not validate under the new key")
		}
		de.pollDirectPathProgress(time.Time{})
		de.mu.Lock()
		if de.liveUntil != was {
			t.Errorf("pair sent before the key change moved the window by %v", de.liveUntil.Sub(was))
		}
		de.mu.Unlock()

		sent.sendNow()
		time.Sleep(10 * time.Millisecond)
		de.pollDirectPathProgress(time.Time{})
		de.mu.Lock()
		defer de.mu.Unlock()
		if !de.liveUntil.After(was) {
			t.Error("pair sent under the new key did not extend the window")
		}
	})
}

// On the real clock a pair needs monotonic readings, and the time it is judged
// at is read once the endpoint lock is held.
func TestDirectPathProgressRealClock(t *testing.T) {
	// bare is a trusted direct path, its window ending after window, on an
	// endpoint without the Conn's goroutines.
	bare := func(t *testing.T, window time.Duration, ask progressTestAsk) *endpoint {
		t.Helper()
		ap, now := netip.MustParseAddrPort("192.0.2.1:1234"), mono.Now()
		de := &endpoint{
			c:                  &Conn{directPathRecovery: true, directPathProgress: ask, logf: t.Logf},
			bestAddr:           addrQuality{ap: ap},
			bestAddrSince:      now.Add(-time.Second),
			trustBestAddrUntil: now.Add(trustUDPAddrDuration),
			liveUntil:          now.Add(window),
			endpointState:      map[netip.AddrPort]*endpointState{ap: {}},
		}
		t.Cleanup(func() {
			de.mu.Lock()
			defer de.mu.Unlock()
			de.stopLivenessLocked()
		})
		return de
	}

	for _, wall := range []string{"neither", "sent", "received"} {
		t.Run("wall-time/"+wall, func(t *testing.T) {
			de := bare(t, time.Second, func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
				sentAt, recvAt, ok := progressTestPair(10*time.Millisecond, 5*time.Millisecond)
				if wall == "sent" {
					sentAt = sentAt.Round(0)
				}
				if wall == "received" {
					recvAt = recvAt.Round(0)
				}
				return sentAt, recvAt, ok
			})
			was := de.liveUntil
			de.pollDirectPathProgress(time.Time{})
			de.mu.Lock()
			defer de.mu.Unlock()
			if extended := de.liveUntil != was; extended != (wall == "neither") {
				t.Errorf("wall time %s: extended=%t", wall, extended)
			}
		})
	}

	t.Run("lock-wait-past-the-window", func(t *testing.T) {
		const window = time.Second
		entered := make(chan struct{})
		de := bare(t, window, func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
			close(entered)
			return progressTestPair(10*time.Millisecond, 0)
		})
		done := make(chan struct{})
		de.mu.Lock()
		go func() {
			defer close(done)
			de.pollDirectPathProgress(time.Time{})
		}()
		<-entered
		// The window runs from here, however late the poll started.
		was := mono.Now().Add(window)
		de.liveUntil = was
		time.Sleep(window) // the window ends while the poll waits
		de.mu.Unlock()
		<-done
		de.mu.Lock()
		defer de.mu.Unlock()
		if de.liveUntil != was {
			t.Errorf("a window that ended during the wait moved by %v", de.liveUntil.Sub(was))
		}
	})
}
