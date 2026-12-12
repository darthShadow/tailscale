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
	rec := &pathRecorder{}
	_, de := recoveryTestEndpointFunc(t, recovery, rec.record)
	rec.take()
	time.Sleep(50 * time.Millisecond)
	best := de.bestAddr.ap
	recoveryTestPong(t, de, best, mono.Now().Add(-50*time.Millisecond), 0)
	base := DirectPath{Addr: best, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(trustUDPAddrDuration)}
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
	recoverySynctest(t, func(t *testing.T) {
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
		recoveryTestPong(t, de, a, mono.Now().Add(-50*time.Millisecond), 0)
		wantPublications(t, rec, "first validation",
			DirectPath{Addr: a, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(trustUDPAddrDuration), Changed: true})

		recoveryTestPong(t, de, b, mono.Now().Add(-time.Millisecond), 0)
		wantPublications(t, rec, "switch to a better address",
			DirectPath{Addr: b, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(trustUDPAddrDuration), Changed: true})

		time.Sleep(time.Second)
		recoveryTestPong(t, de, b, mono.Now().Add(-time.Millisecond), 0)
		wantPublications(t, rec, "refresh",
			DirectPath{Addr: b, Disco: recoveryTestDisco, ValidUntil: mono.Now().Add(trustUDPAddrDuration)})
	})
}

// A new peer endpoint publishes one hold, never a clear before it: the
// revalidation inside it publishes nothing.
func TestDirectPathPublishesOneHoldForANewEndpoint(t *testing.T) {
	recoveryTestTimeouts(t)
	newAddr := netip.MustParseAddrPort("192.0.2.2:5678")
	for _, source := range []string{"netmap", "callmemaybe", "ping"} {
		t.Run(source, func(t *testing.T) {
			recoverySynctest(t, func(t *testing.T) {
				de, rec, base := publishTestEndpoint(t)
				switch source {
				case "netmap":
					de.updateFromNode(publishTestNode(de, de.disco.Load().keyFromControl(), base.Addr, newAddr), false, false)
				case "callmemaybe":
					de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{base.Addr, newAddr}})
				case "ping":
					de.addCandidateEndpoint(newAddr, stun.NewTxID())
				}
				synctest.Wait()
				wantPublications(t, rec, "new endpoint",
					DirectPath{Addr: base.Addr, Disco: recoveryTestDisco, ValidUntil: base.ValidUntil, Hold: true})
			})
		})
	}
}

// Each way the path ends publishes one clear.
func TestDirectPathPublishesEachClear(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, reason := range []string{"disco-key-change", "ping-timeout", "send-error", "liveness-loss", "rebind", "removal"} {
		t.Run(reason, func(t *testing.T) {
			recoverySynctest(t, func(t *testing.T) {
				de, rec, base := publishTestEndpoint(t)
				switch reason {
				case "disco-key-change":
					de.updateFromNode(publishTestNode(de, key.NewDisco().Public(), base.Addr), false, false)
				case "ping-timeout":
					// The trust has ended and a ping to the best address goes unanswered.
					de.mu.Lock()
					de.trustBestAddrUntil = mono.Now().Add(-time.Second)
					de.startDiscoPingLocked(de.bestAddr.epAddr, mono.Now(), pingDiscovery, 0, nil)
					de.mu.Unlock()
					time.Sleep(pingTimeoutDuration + time.Millisecond)
				case "send-error":
					de.noteBadEndpoint(de.bestAddr.epAddr)
				case "liveness-loss":
					// Data is flowing and the heartbeat to the trusted path goes
					// unanswered for max(1s, 3*latency).
					de.mu.Lock()
					de.lastSendData = mono.Now()
					de.startDiscoPingLocked(de.bestAddr.epAddr, mono.Now(), pingHeartbeat, 0, nil)
					de.mu.Unlock()
					time.Sleep(time.Second + time.Millisecond)
				case "rebind":
					de.noteConnectivityChange()
				case "removal":
					de.stopAndReset()
				}
				synctest.Wait()
				wantPublications(t, rec, reason, DirectPath{})
			})
		})
	}
}

// After its removal clear, an endpoint publishes nothing, so a late send error
// or CallMeMaybe on the removed *endpoint cannot clear its replacement's record.
func TestDirectPathRemovedEndpointStaysQuiet(t *testing.T) {
	recoveryTestTimeouts(t)
	recoverySynctest(t, func(t *testing.T) {
		de, rec, base := publishTestEndpoint(t)
		de.stopAndReset()
		wantPublications(t, rec, "removal", DirectPath{})

		de.noteBadEndpoint(epAddr{ap: base.Addr})
		de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:5678")}})
		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.3:9012"), stun.NewTxID())
		de.noteConnectivityChange()
		synctest.Wait()
		wantPublications(t, rec, "late send error, CallMeMaybe, candidate and rebind on the removed endpoint")
	})
}

// A cleared address is not held again by the next new endpoint.
func TestDirectPathClearedAddressGetsNoHold(t *testing.T) {
	recoveryTestTimeouts(t)
	recoverySynctest(t, func(t *testing.T) {
		de, rec, base := publishTestEndpoint(t)
		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.2:5678"), stun.NewTxID())
		synctest.Wait()
		wantPublications(t, rec, "first new endpoint",
			DirectPath{Addr: base.Addr, Disco: recoveryTestDisco, ValidUntil: base.ValidUntil, Hold: true})

		de.noteBadEndpoint(de.bestAddr.epAddr) // clearBestAddrLocked
		wantPublications(t, rec, "send error", DirectPath{})

		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.3:9012"), stun.NewTxID())
		synctest.Wait()
		wantPublications(t, rec, "new endpoint after the clear")
	})
}

// A relay that takes the best address while a hold is published ends the hold:
// the endpoint publishes a clear, not the hold again.
func TestDirectPathRelayTakeoverDuringAHoldPublishesAClear(t *testing.T) {
	recoveryTestTimeouts(t)
	recoverySynctest(t, func(t *testing.T) {
		de, rec, base := publishTestEndpoint(t)
		de.addCandidateEndpoint(netip.MustParseAddrPort("192.0.2.2:5678"), stun.NewTxID())
		synctest.Wait()
		wantPublications(t, rec, "new endpoint",
			DirectPath{Addr: base.Addr, Disco: recoveryTestDisco, ValidUntil: base.ValidUntil, Hold: true})

		relay := addrQuality{epAddr: epAddr{ap: netip.MustParseAddrPort("198.51.100.7:3478")}, relayServerDisco: key.NewDisco().Public()}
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
			recoverySynctest(t, func(t *testing.T) {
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
					if err := de.send(0, [][]byte{make([]byte, packet.GeneveFixedHeaderLength+4)}, packet.GeneveFixedHeaderLength, false); err != nil {
						t.Fatal(err)
					}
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
