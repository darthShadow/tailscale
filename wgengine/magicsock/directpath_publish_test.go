// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

// pathRecorder is an Options.DirectPathFunc that keeps what it is given.
type pathRecorder struct {
	mu  sync.Mutex
	got []DirectPath
}

func (r *pathRecorder) record(_ key.NodePublic, p DirectPath) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, p)
}

// take returns what was published since the last call.
func (r *pathRecorder) take() []DirectPath {
	r.mu.Lock()
	defer r.mu.Unlock()
	got := r.got
	r.got = nil
	return got
}

func wantPublications(t *testing.T, r *pathRecorder, what string, want ...DirectPath) {
	t.Helper()
	if got := r.take(); !slices.Equal(got, want) {
		t.Errorf("%s: published %+v, want %+v", what, got, want)
	}
}

// publishTestEndpoint returns a recovery endpoint whose trusted best address
// (192.0.2.1:1234) a direct pong has just published, and the published value.
// The recorder is empty on return.
func publishTestEndpoint(t *testing.T) (*endpoint, *pathRecorder, DirectPath) {
	t.Helper()
	return publishTestEndpointOption(t, true)
}

// publishTestEndpointOption is publishTestEndpoint with Options.DirectPathRecovery
// set to recovery.
func publishTestEndpointOption(t *testing.T, recovery bool) (*endpoint, *pathRecorder, DirectPath) {
	t.Helper()
	return publishTestConn(t, recovery, idlePacketListener{})
}

// publishTestConn is publishTestEndpointOption with the Conn's sockets bound
// through listener. The Conn is de.c.
func publishTestConn(
	t *testing.T, recovery bool, listener nettype.PacketListener,
) (*endpoint, *pathRecorder, DirectPath) {
	t.Helper()
	rec := &pathRecorder{}
	_, de := recoveryTestEndpointListener(t, recovery, rec.record, listener)
	rec.take()
	time.Sleep(50 * time.Millisecond)
	best := de.bestAddr.ap
	recoveryTestPong(t, de, best, mono.Now().Add(-50*time.Millisecond))
	validFor := trustUDPAddrDuration
	if de.c.directPathRecovery {
		validFor = directPathSilenceWindow // never later than the trust bound
	}
	base := DirectPath{
		Addr: best, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(validFor), Latency: 50 * time.Millisecond,
	}
	wantPublications(t, rec, "the pong that trusts the best address", base)
	return de, rec, base
}

// publishTestNode is the network map's view of de's peer, with the control disco
// key and endpoints given.
func publishTestNode(de *endpoint, discoKey key.DiscoPublic, eps ...netip.AddrPort) tailcfg.NodeView {
	return (&tailcfg.Node{ID: 1, Key: de.publicKey, DiscoKey: discoKey, Endpoints: eps}).View()
}

// Every trusted direct pong for the best address publishes once, with Changed
// true for the first validation and a switch, and false for a refresh.
func TestDirectPathPublishesEveryTrustedPong(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		rec := &pathRecorder{}
		_, de := recoveryTestEndpointFunc(t, true, rec.record)
		a := de.bestAddr.ap
		b := netip.MustParseAddrPort("192.0.2.2:5678")
		de.mu.Lock()
		de.clearBestAddrLocked() // no trusted path yet
		de.endpointState[b] = &endpointState{}
		de.mu.Unlock()
		rec.take()

		time.Sleep(50 * time.Millisecond)
		recoveryTestPong(t, de, a, mono.Now().Add(-50*time.Millisecond))
		wantPublications(t, rec, "first validation", DirectPath{
			Addr: a, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(directPathSilenceWindow), Changed: true,
			Latency: 50 * time.Millisecond,
		})

		recoveryTestPong(t, de, b, mono.Now().Add(-time.Millisecond))
		wantPublications(t, rec, "switch to a better address", DirectPath{
			Addr: b, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(directPathSilenceWindow), Changed: true,
			Latency: time.Millisecond,
		})

		time.Sleep(time.Second)
		recoveryTestPong(t, de, b, mono.Now().Add(-time.Millisecond))
		wantPublications(t, rec, "refresh", DirectPath{
			Addr: b, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(directPathSilenceWindow),
			Latency: time.Millisecond,
		})
	})
}

// A new peer endpoint publishes nothing: it says nothing against the path in
// use. An idle peer's window then ends with one clear, and a later heartbeat
// publishes nothing more.
func TestDirectPathPublishesNothingForANewEndpoint(t *testing.T) {
	recoveryTestTimeouts(t)
	newAddr := netip.MustParseAddrPort("192.0.2.2:5678")
	for _, source := range []string{"netmap", "callmemaybe", "ping"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				de, rec, base := publishTestEndpoint(t)
				switch source {
				case "netmap":
					node := publishTestNode(de, de.disco.Load().keyFromControl(), base.Addr, newAddr)
					de.updateFromNode(node, false, false)
				case "callmemaybe":
					de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{base.Addr, newAddr}})
				case "ping":
					de.addCandidateEndpoint(newAddr, stun.NewTxID())
				default:
					t.Fatalf("unknown source %q", source)
				}
				synctest.Wait()
				wantPublications(t, rec, "new endpoint")
				time.Sleep(directPathSilenceWindow)
				synctest.Wait()
				wantPublications(t, rec, "the idle window ending", DirectPath{})
				de.heartbeat()
				wantPublications(t, rec, "a heartbeat after the window")
			})
		})
	}
}

// Each way the path ends publishes one clear.
func TestDirectPathPublishesEachClear(t *testing.T) {
	recoveryTestTimeouts(t)
	reasons := []string{"disco-key-change", "ping-timeout", "send-error", "liveness-loss", "rebind", "removal"}
	for _, reason := range reasons {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				de, rec, base := publishTestEndpoint(t)
				switch reason {
				case "disco-key-change":
					de.updateFromNode(publishTestNode(de, key.NewDisco().Public(), base.Addr), false, false)
				case "ping-timeout":
					// The trust has ended and a ping to the best address goes unanswered.
					// Without its silence timer, only the timeout can publish the clear.
					de.mu.Lock()
					de.stopLivenessLocked()
					de.trustBestAddrUntil = mono.Now().Add(-time.Second)
					de.startDiscoPingLocked(de.bestAddr.epAddr, mono.Now(), pingDiscovery, 0, nil)
					de.mu.Unlock()
					time.Sleep(pingTimeoutDuration + time.Millisecond)
				case "send-error":
					de.noteBadEndpoint(de.bestAddr.epAddr)
				case "liveness-loss":
					// Data is flowing and the trusted path stays silent for the whole
					// window.
					de.mu.Lock()
					de.lastSendData = mono.Now()
					de.mu.Unlock()
					time.Sleep(directPathSilenceWindow + time.Millisecond)
				case "rebind":
					de.noteConnectivityChange()
				case "removal":
					de.stopAndReset()
				default:
					t.Fatalf("unknown reason %q", reason)
				}
				synctest.Wait()
				wantPublications(t, rec, reason, DirectPath{})
			})
		})
	}
}

// A Conn.Rebind whose IPv4 bind fails closes the old sockets all the same: with
// recovery on it publishes each endpoint's clear and starts the freshness
// boundary, so a pong the old socket had already read cannot renew the path.
// With recovery off the failed rebind stays upstream's: it returns at once and
// publishes nothing.
func TestDirectPathFailedBindRebindClearsAndRejectsOldPongs(t *testing.T) {
	recoveryTestTimeouts(t)
	// A recovery episode that is already open (the silence window ended) has its
	// boundary at the deadline, so the rebind must move it itself: the ping the late
	// pong answers was sent after the episode began and before the rebind.
	// Both callers of rebind that can leave the sockets unbound.
	rebinds := map[string]func(*Conn){
		"Rebind":           (*Conn).Rebind,
		"SetPreferredPort": func(c *Conn) { c.SetPreferredPort(1234) },
	}
	for _, tc := range []struct {
		name      string
		rebind    string
		inEpisode bool
	}{
		{"recovery", "Rebind", false},
		{"recovery_inside_an_episode", "Rebind", true},
		{"recovery_port_change", "SetPreferredPort", false},
		{"recovery_port_change_inside_an_episode", "SetPreferredPort", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				ln := new(failableListener)
				de, rec, base := publishTestConn(t, true, ln)
				if tc.inEpisode {
					time.Sleep(directPathSilenceWindow)
					synctest.Wait()
					wantPublications(t, rec, "the window ending", DirectPath{})
					de.mu.Lock()
					inside := de.bestAddrAt.Before(de.freshAfter)
					de.mu.Unlock()
					if !inside {
						t.Fatal("the fixture did not open a recovery episode")
					}
				}
				time.Sleep(10 * time.Millisecond)
				pingSentBeforeRebind := mono.Now()
				time.Sleep(10 * time.Millisecond)

				ln.refuse.Store(true)
				rebinds[tc.rebind](de.c)
				synctest.Wait()
				// Inside an episode the clear is already out, so there is none to add.
				got := rec.take()
				if !tc.inEpisode && (len(got) == 0 || got[0] != (DirectPath{})) {
					t.Fatalf("a rebind whose IPv4 bind failed published %+v, want a clear first", got)
				}
				for _, p := range got {
					if p.Addr.IsValid() {
						t.Errorf("a rebind whose IPv4 bind failed published %+v, want only clears", p)
					}
				}

				// The reply to a ping sent before the rebind arrives after it.
				recoveryTestDeliverPong(de, base.Addr, pingSentBeforeRebind)
				synctest.Wait()
				for _, p := range rec.take() {
					if p.Addr.IsValid() {
						t.Errorf("a pong to a ping from before the failed rebind published %+v", p)
					}
				}
				de.mu.Lock()
				trusted := mono.Now().Before(de.trustBestAddrUntil)
				de.mu.Unlock()
				if trusted {
					t.Error("a pong to a ping from before the failed rebind renewed the trust in the best address")
				}
			})
		})
	}
	for name, rebind := range rebinds {
		t.Run("recovery_off_"+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				ln := new(failableListener)
				de, rec, _ := publishTestConn(t, false, ln)
				ln.refuse.Store(true)
				rebind(de.c)
				synctest.Wait()
				wantPublications(t, rec, "a rebind whose IPv4 bind failed, recovery off")
			})
		})
	}
}

// After its removal clear, an endpoint publishes nothing, so a late send error
// or CallMeMaybe on the removed *endpoint cannot clear its replacement's record.
func TestDirectPathRemovedEndpointStaysQuiet(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		de, rec, base := publishTestEndpoint(t)
		de.stopAndReset()
		wantPublications(t, rec, "removal", DirectPath{})

		de.noteBadEndpoint(epAddr{ap: base.Addr})
		cmm := &disco.CallMeMaybe{MyNumber: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:5678")}}
		de.handleCallMeMaybe(cmm)
		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.3:9012"), stun.NewTxID())
		de.noteConnectivityChange()
		synctest.Wait()
		wantPublications(t, rec, "late send error, CallMeMaybe, candidate and rebind on the removed endpoint")
	})
}

// A new endpoint publishes nothing, before or after a clear.
func TestDirectPathNewEndpointAfterAClearPublishesNothing(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		de, rec, _ := publishTestEndpoint(t)
		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.2:5678"), stun.NewTxID())
		synctest.Wait()
		wantPublications(t, rec, "first new endpoint")

		de.noteBadEndpoint(de.bestAddr.epAddr) // clearBestAddrLocked
		wantPublications(t, rec, "send error", DirectPath{})

		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.3:9012"), stun.NewTxID())
		synctest.Wait()
		wantPublications(t, rec, "new endpoint after the clear")
	})
}

// A relay that takes the best address after the direct path's window ended, and
// before the silence timer has run, publishes a clear: the direct path is gone.
func TestDirectPathRelayTakeoverPublishesAClear(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		de, rec, _ := publishTestEndpoint(t)
		de.mu.Lock()
		de.livenessTimer.Stop() // a slow timer
		de.mu.Unlock()
		time.Sleep(directPathSilenceWindow) // the direct path is untrusted, so a relay may take over
		synctest.Wait()
		wantPublications(t, rec, "the window ending before its timer runs")

		relay := addrQuality{
			ap:               netip.MustParseAddrPort("198.51.100.7:3478"),
			relayServerDisco: key.NewDisco().Public(),
		}
		relay.vni.Set(1)
		de.udpRelayEndpointReady(relay)
		synctest.Wait()
		wantPublications(t, rec, "relay takes the best address", DirectPath{})
	})
}

// With DirectPathRecovery off, pinging every candidate deletes an endpoint that
// left the network map, best address included. The deletion happens under the
// endpoint lock in heartbeat and in send, and each publishes the clear.
func TestDirectPathDeletionWithoutRecoveryPublishesAClear(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, entry := range []string{"heartbeat", "send"} {
		t.Run(entry, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				de, rec, base := publishTestEndpointOption(t, false)
				de.mu.Lock()
				de.endpointState[base.Addr].index = indexSentinelDeleted // gone from the network map
				de.trustBestAddrUntil = mono.Now().Add(-time.Second)     // expiry publishes nothing
				de.lastSendExt = mono.Now()
				de.mu.Unlock()
				switch entry {
				case "heartbeat":
					de.heartbeat()
				case "send":
					if err := de.send(0, recoveryTestDataBatch(), packet.GeneveFixedHeaderLength, false); err != nil {
						t.Fatal(err)
					}
				default:
					t.Fatalf("unknown entry %q", entry)
				}
				synctest.Wait()
				de.mu.Lock()
				deleted := !de.bestAddr.ap.IsValid()
				de.mu.Unlock()
				if !deleted {
					t.Fatal("the fixture did not delete the best address, so it no longer covers the deletion")
				}
				wantPublications(t, rec, entry+" deletes the best address", DirectPath{})
			})
		})
	}
}
