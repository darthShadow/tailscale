// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"tailscale.com/disco"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/net/tstun"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/bools"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/mak"
	"tailscale.com/util/ringlog"
	"tailscale.com/util/slicesx"
)

var mtuProbePingSizesV4 []int
var mtuProbePingSizesV6 []int

func init() {
	for _, m := range tstun.WireMTUsToProbe {
		mtuProbePingSizesV4 = append(mtuProbePingSizesV4, pktLenToPingSize(m, false))
		mtuProbePingSizesV6 = append(mtuProbePingSizesV6, pktLenToPingSize(m, true))
	}
}

// endpoint is a wireguard/conn.Endpoint. In wireguard-go and kernel WireGuard
// there is only one endpoint for a peer, but in Tailscale we distribute a
// number of possible endpoints for a peer which would include the all the
// likely addresses at which a peer may be reachable. This endpoint type holds
// the information required that when wireguard-go wants to send to a
// particular peer (essentially represented by this endpoint type), the send
// function can use the currently best known Tailscale endpoint to send packets
// to the peer.
type endpoint struct {
	// atomically accessed; declared first for alignment reasons
	lastRecvWG            mono.AtomicTime // last time there were incoming packets from this peer destined for wireguard-go (e.g. not disco)
	lastRecvUDPAny        mono.AtomicTime // last time there were incoming UDP packets from this peer of any kind
	numStopAndResetAtomic int64
	debugUpdates          *ringlog.RingLog[EndpointChange]

	// These fields are initialized once and never modified.
	c            *Conn
	nodeID       tailcfg.NodeID
	publicKey    key.NodePublic // peer public key (for WireGuard + DERP)
	publicKeyHex string         // cached output of publicKey.UntypedHexString
	fakeWGAddr   netip.AddrPort // the UDP address we tell wireguard-go we're using
	nodeAddr     netip.Addr     // the node's first tailscale address; used for logging & wireguard rate-limiting (Issue 6686)

	// disco is non-nil if the peer supports disco, and in that case holds
	// the peer's disco key and short string.
	// It is safe to load and read the contents of the value, but the caller
	// must not store directly into this field. Instead, use
	// [updateDiscoKey] and [updateTSMPDiscoKey].
	disco atomic.Pointer[endpointDisco]

	// mu protects all following fields.
	mu syncs.Mutex // Lock ordering: Conn.mu, then endpoint.mu

	heartBeatTimer            *time.Timer    // nil while not armed; set only by armHeartbeatLocked
	lastSendExt               mono.Time      // last time there were outgoing packets sent to this peer from an external trigger (e.g. wireguard-go or disco pingCLI)
	lastSendAny               mono.Time      // last time there were outgoing packets sent this peer from any trigger, internal or external to magicsock
	lastFullPing              mono.Time      // last time we pinged all disco or wireguard only endpoints
	lastUDPRelayPathDiscovery mono.Time      // last time we ran UDP relay path discovery
	derpAddr                  netip.AddrPort // fallback/bootstrap path, if non-zero (non-zero for well-behaved clients)

	bestAddr           addrQuality // best non-DERP path; zero if none; mutate via setBestAddrLocked()
	bestAddrAt         mono.Time   // time best address re-confirmed
	bestAddrSince      mono.Time   // when bestAddr last changed to its current address; zero if none
	trustBestAddrUntil mono.Time   // time when bestAddr expires
	freshAfter         mono.Time   // earliest ping whose pong may validate the current recovery episode
	lastSendData       mono.Time   // last outgoing data packet, excluding disco pings
	sentPing           map[stun.TxID]sentPing
	endpointState      map[netip.AddrPort]*endpointState // netip.AddrPort type for key (instead of [epAddr]) as [endpointState] is irrelevant for Geneve-encapsulated paths
	isCallMeMaybeEP    map[netip.AddrPort]bool

	// liveUntil is, under DirectPathRecovery, when the silence window of a direct
	// bestAddr ends: directPathSilenceWindow after its last accepted direct pong,
	// or after the receipt of the last pair accepted from
	// Options.DirectPathProgress. Zero means no window is open. Only
	// handlePongConnLocked, refreshFromLatePongLocked, pollDirectPathProgress
	// (which extends an open window and opens none), onSilenceExpiry and
	// stopLivenessLocked write it. livenessTimer fires onSilenceExpiry at
	// liveUntil.
	liveUntil     mono.Time
	livenessTimer *time.Timer

	// lastNonBestIOAt is, under DirectPathRecovery, when a packet to or from the
	// peer last used a route other than the direct bestAddr. A pair from
	// Options.DirectPathProgress sent no later than this proves nothing about
	// bestAddr, so it is refused.
	lastNonBestIOAt mono.Time
	// lastProofAt is the latest receipt time of an accepted progress pair for the
	// current bestAddr; zero if none. The timeout of a ping sent before it leaves
	// bestAddr in place.
	lastProofAt mono.Time

	// Under DirectPathRecovery, progressAsking is set while a call to
	// Options.DirectPathProgress that an event started is in flight, and
	// progressOwed when an event that came meanwhile calls for another.
	// progressAskedAt is when the newest call that has returned was made, by an
	// event or a probe tick.
	// heldPong waits for such a return.
	progressAsking  bool
	progressOwed    bool
	progressAskedAt mono.Time
	heldPong        heldPong

	// pathDisco is the disco key of the last direct pong that trusted bestAddr.
	// publishDirectPathLocked reports it for the trusted address.
	pathDisco key.DiscoPublic

	// published is the last direct path that publishDirectPathLocked passed to
	// Options.DirectPathFunc; the zero value means none or cleared.
	published DirectPath

	// heartbeatGen counts the arms and stops of heartBeatTimer. A callback that
	// carries an older count does nothing.
	heartbeatGen uint64
	// idleBackoff is, under DirectPathRecovery, the nominal probe delay of a
	// peer with neither a trusted direct path nor recent data. Zero means the
	// next such delay starts the backoff again.
	idleBackoff time.Duration
	// lastCallMeMaybe is when sendDiscoPingsLocked last asked the peer to call
	// back; zero if not since the last disco reset.
	lastCallMeMaybe mono.Time
	// removed marks an endpoint that peerMap has dropped: its heartbeat timer
	// is never armed again.
	removed bool

	// The following fields are related to the new "silent disco"
	// implementation that's a WIP as of 2022-10-20.
	// See #540 for background.
	heartbeatDisabled bool
	probeUDPLifetime  *probeUDPLifetime // UDP path lifetime probing; nil if disabled

	expired         bool // whether the node has expired
	isWireguardOnly bool // whether the endpoint is WireGuard only. Must not be changed after initializing the endpont.
	relayCapable    bool // whether the node is capable of speaking via a [tailscale.com/net/udprelay.Server]
}

// Under Options.DirectPathRecovery one timer per peer probes its direct path.
// Each delay is drawn uniformly within a fifth of its nominal value, so peers
// that started together do not keep probing together.
const (
	// directPathActiveInterval is the probe cadence of a trusted path whose
	// peer has recent data. A path that has been silent for its cadence plus
	// this long is suspect.
	directPathActiveInterval = 250 * time.Millisecond
	// directPathIdleInterval is the probe cadence of a trusted path without
	// recent data and of a peer with recent data but no trusted path. It is
	// also the first step of the backoff of a peer with neither, which
	// discoPingInterval caps, and the spacing of pings back to one address (see
	// addCandidateEndpoint).
	directPathIdleInterval = 500 * time.Millisecond
	// directPathSuspectInterval is the retry cadence of a suspect path.
	directPathSuspectInterval = 150 * time.Millisecond
	// directPathLateReplyHorizon is how long after its ping a reply can still
	// renew a live path.
	directPathLateReplyHorizon = 15 * time.Second
)

// directPathSilenceWindow is how long, under Options.DirectPathRecovery, a
// direct best address stays trusted after its last accepted direct pong, or
// after the receipt of acknowledged data accepted from
// Options.DirectPathProgress. A path that stays silent that long is treated as
// lost whatever its round-trip time, and any reply that arrives within the
// window keeps it, so a path whose replies are delayed by a deep queue survives
// while a dead one is withdrawn within the window.
const directPathSilenceWindow = 2500 * time.Millisecond

// publishCause is why a mutator calls publishDirectPathLocked.
type publishCause uint8

const (
	// causeMutation is any mutator that brings no evidence that the best address works.
	causeMutation publishCause = iota
	// causeDirectPong is a direct pong for the best address: fresh evidence that it works.
	causeDirectPong
	// causeDirectProgress is an accepted pair from Options.DirectPathProgress:
	// fresh evidence that the trusted best address works, with no round-trip time.
	causeDirectProgress
)

// publishDirectPathLocked passes the endpoint's direct path to
// Options.DirectPathFunc. Each mutator calls it once, at the end of its de.mu
// critical section, so the function sees the final state; the nested helpers
// (revalidateLocked, clearBestAddrLocked, setBestAddrLocked,
// deleteEndpointLocked) never call it.
//
// The value is the trusted direct best address, else zero. DirectPath.Hold is
// never set. A trusted address is published only when cause is causeDirectPong
// or causeDirectProgress: a direct pong for the best address and an accepted
// progress pair are the events that are fresh evidence it works, so any other
// mutator leaves a trusted path as it was published. causeDirectProgress marks
// the value FromProgress and gives it no Latency. Zero (a clear) is published
// only when the last published value is not zero, so an endpoint that was
// removed, or never had a path, stays quiet. changed is DirectPath.Changed of a
// trusted value.
//
// Under DirectPathRecovery the published ValidUntil is the end of the silence
// window, never later than the trust bound (directValidUntilLocked). When it
// passes, onSilenceExpiry publishes the clear, whether or not the peer has
// recent data. Readers compare ValidUntil with mono.Now() and do not wait for
// it.
//
// de.mu must be held.
func (de *endpoint) publishDirectPathLocked(cause publishCause, changed bool) {
	publish := de.c.directPathFunc
	if publish == nil {
		return
	}
	now := mono.Now()
	var path DirectPath
	switch {
	case de.isWireguardOnly:
		// A WireGuard-only peer has no disco key, so nothing validated its path.
	case de.directTrustedLocked(now):
		if cause == causeMutation {
			return
		}
		path = DirectPath{
			Addr: de.bestAddr.ap, Disco: de.pathDisco, ValidUntil: de.directValidUntilLocked(), Changed: changed,
			Latency: de.bestAddr.latency,
		}
		if cause == causeDirectProgress {
			path.Latency, path.FromProgress = 0, true
		}
	default:
		// No trusted direct address: path stays zero, a clear.
	}
	if !path.Addr.IsValid() && !de.published.Addr.IsValid() {
		return
	}
	de.published = path
	publish(de.publicKey, path)
}

func (de *endpoint) dataActiveLocked(now mono.Time) bool {
	return !de.lastSendData.IsZero() && now.Sub(de.lastSendData) < 5*time.Second
}

func (de *endpoint) recoveryEpisodeRetryLocked(now mono.Time) bool {
	return de.bestAddrAt.Before(de.freshAfter) && now.Sub(de.freshAfter) < 5*time.Second
}

// recoveryDirectLocked reports whether the silence window, not trustBestAddrUntil,
// decides if bestAddr is trusted: DirectPathRecovery is on and bestAddr is a
// direct address of a peer that has a disco key. A UDP peer relay address and a
// WireGuard-only peer keep upstream's trust bound.
//
// de.mu must be held.
func (de *endpoint) recoveryDirectLocked() bool {
	return de.c.directPathRecovery && !de.isWireguardOnly && de.bestAddr.isDirect()
}

// directValidUntilLocked is the instant before which a direct bestAddr counts as
// trusted. Under DirectPathRecovery that is the end of the silence window, never
// later than trustBestAddrUntil, and zero while no window is open; otherwise it
// is trustBestAddrUntil.
//
// It only reads state. de.mu must be held.
func (de *endpoint) directValidUntilLocked() mono.Time {
	if !de.recoveryDirectLocked() {
		return de.trustBestAddrUntil
	}
	if de.liveUntil.IsZero() {
		return 0
	}
	return min(de.liveUntil, de.trustBestAddrUntil)
}

// bestAddrTrustedLocked reports whether bestAddr is trusted at now. Under
// DirectPathRecovery a direct bestAddr is trusted strictly before its valid-until
// instant, so now == the deadline is untrusted at every site. Any other bestAddr
// is trusted strictly before trustBestAddrUntil, as upstream's now.Before check.
//
// It only reads state: a delayed onSilenceExpiry does not change the answer.
// de.mu must be held.
func (de *endpoint) bestAddrTrustedLocked(now mono.Time) bool {
	return now.Before(de.directValidUntilLocked())
}

// bestAddrUntrustedLocked reports whether bestAddr is untrusted at now. It is the
// negation of bestAddrTrustedLocked under DirectPathRecovery for a direct
// bestAddr. Otherwise it is upstream's now.After(trustBestAddrUntil), so the
// sites that treat the trust bound itself as still trusted keep doing so.
//
// de.mu must be held.
func (de *endpoint) bestAddrUntrustedLocked(now mono.Time) bool {
	if de.recoveryDirectLocked() {
		return !now.Before(de.directValidUntilLocked())
	}
	return now.After(de.trustBestAddrUntil)
}

// directTrustedLocked reports whether bestAddr is a direct address that is
// trusted at now.
//
// de.mu must be held.
func (de *endpoint) directTrustedLocked(now mono.Time) bool {
	return de.bestAddr.isDirect() && de.bestAddrTrustedLocked(now)
}

// effectiveFreshAfterLocked is freshAfter with an elapsed silence window folded
// in. A direct bestAddr whose window has ended makes pings sent before the end
// too old to renew it, even while onSilenceExpiry has not yet run to say so.
//
// de.mu must be held.
func (de *endpoint) effectiveFreshAfterLocked(now mono.Time) mono.Time {
	if !de.liveUntil.IsZero() && !now.Before(de.liveUntil) && de.recoveryDirectLocked() {
		return max(de.freshAfter, de.liveUntil)
	}
	return de.freshAfter
}

// consumeElapsedSilenceLocked moves an elapsed silence window into freshAfter.
// Every site that stops the window or replaces bestAddr calls it first, so a
// pong to a ping sent before the window ended cannot renew a path whose window
// ended whichever mutator wins the race with onSilenceExpiry.
//
// de.mu must be held.
func (de *endpoint) consumeElapsedSilenceLocked(now mono.Time) {
	if ef := de.effectiveFreshAfterLocked(now); ef.After(de.freshAfter) {
		de.freshAfter = ef
	}
}

// revalidateLocked expires trust while retaining the current path and its
// latency, and pings targets. The caller has ended the silence window and opens
// the recovery episode by moving freshAfter to now.
//
// de.mu must be held.
func (de *endpoint) revalidateLocked(now mono.Time, targets iter.Seq[netip.AddrPort]) {
	de.trustBestAddrUntil = now
	de.pingCandidatesLocked(now, targets)
}

// pingCandidatesLocked sends a discovery ping to each target that has an
// endpointState, ahead of its usual ping spacing. It changes no trust, window or
// episode state and publishes nothing: the callers decide what the pings mean. A
// new peer endpoint says nothing against the path in use, so it only pings; a
// reply from the current path renews its window, and a path left unanswered and
// not replaced ends at liveUntil. A candidate that is not betterAddr takes over
// when its reply finds the path untrusted, or when it answers a ping sent once
// the path was silent and the path has not answered since
// (directPathSilentLocked and, with DirectPathProgress set,
// progressAnsweredLocked).
//
// de.mu must be held.
func (de *endpoint) pingCandidatesLocked(now mono.Time, targets iter.Seq[netip.AddrPort]) {
	for addr := range targets {
		if st := de.endpointState[addr]; st != nil {
			st.lastPing = 0
			de.startDiscoPingLocked(epAddr{ap: addr}, now, pingDiscovery, 0, nil)
		}
	}
}

// stopLivenessLocked ends the silence window: it folds an elapsed window into
// freshAfter, stops the timer and zeroes liveUntil. Call it before anything
// that clears or replaces bestAddr while that still names the window's address.
//
// de.mu must be held.
func (de *endpoint) stopLivenessLocked() {
	de.consumeElapsedSilenceLocked(mono.Now())
	de.liveUntil = 0
	if de.livenessTimer != nil {
		de.livenessTimer.Stop()
		de.livenessTimer = nil
	}
}

// armSilenceTimerLocked replaces the silence timer with one that calls
// onSilenceExpiry(addr, deadline) at deadline. The callback checks the pair
// against the current state, so a timer that fired while a newer pong or progress
// pair replaced it does nothing. Sending data touches no timer.
//
// de.mu must be held.
func (de *endpoint) armSilenceTimerLocked(addr epAddr, now, deadline mono.Time) {
	if de.livenessTimer != nil {
		de.livenessTimer.Stop()
	}
	de.livenessTimer = time.AfterFunc(deadline.Sub(now), func() { de.onSilenceExpiry(addr, deadline) })
}

// onSilenceExpiry ends a silence window at deadline. It is the only function that
// ends a window because of silence, so the read-only trust checks never write.
// A timer that a later pong or progress pair, a clear or a rebind replaced finds
// liveUntil or bestAddr changed and does nothing.
//
// It ends the trust and publishes the clear. For a peer that may be probed it
// then pings every candidate at once. It arms no probe timer, because one is
// already running: only a reply to a ping opens a window (a progress pair only
// extends an open one), and whatever pings
// such a peer, or lets it be probed again, leaves the timer armed. stopAndReset,
// which stops the timer, also drops the outstanding pings. A peer with recent
// data also asks for new STUN endpoints; an idle one does not, so many idle
// peers losing their paths cause no burst of STUN.
func (de *endpoint) onSilenceExpiry(addr epAddr, deadline mono.Time) {
	de.mu.Lock()
	if !de.c.directPathRecovery || de.liveUntil != deadline || de.bestAddr.epAddr != addr {
		de.mu.Unlock()
		return
	}
	if de.livenessTimer != nil {
		de.livenessTimer.Stop()
		de.livenessTimer = nil
	}
	de.liveUntil = 0
	if de.trustBestAddrUntil.After(deadline) {
		de.trustBestAddrUntil = deadline
	}
	de.freshAfter = max(de.freshAfter, deadline)
	de.idleBackoff = 0
	de.publishDirectPathLocked(causeMutation, false)
	if !de.canDirectPathProbeLocked() {
		de.mu.Unlock()
		return
	}
	now := mono.Now()
	active := de.dataActiveLocked(now)
	if active {
		de.c.logf("magicsock: disco: node %v revalidate (liveness)", de.publicKey.ShortString())
	}
	de.pingCandidatesLocked(now, maps.Keys(de.endpointState))
	de.mu.Unlock()
	if active {
		go de.c.ReSTUN("direct-path-lost")
	}
}

// udpRelayEndpointReady determines whether the given relay [addrQuality] should
// be installed as de.bestAddr. It is only called by [relayManager] once it has
// determined maybeBest is functional via [disco.Pong] reception.
func (de *endpoint) udpRelayEndpointReady(maybeBest addrQuality) {
	de.mu.Lock()
	defer de.mu.Unlock()
	now := mono.Now()
	curBestAddrTrusted := de.bestAddrTrustedLocked(now)
	sameRelayServer := de.bestAddr.vni.IsSet() && maybeBest.relayServerDisco.Compare(de.bestAddr.relayServerDisco) == 0

	if !curBestAddrTrusted ||
		sameRelayServer ||
		betterAddr(maybeBest, de.bestAddr) {
		// We must set maybeBest as de.bestAddr if:
		//   1. de.bestAddr is untrusted. betterAddr does not consider
		//      time-based trust.
		//   2. maybeBest & de.bestAddr are on the same relay. If the maybeBest
		//      handshake happened to use a different source address/transport,
		//      the relay will drop packets from the 'old' de.bestAddr's.
		//   3. maybeBest is a 'betterAddr'.
		//
		// TODO(jwhited): add observability around !curBestAddrTrusted and sameRelayServer
		// TODO(jwhited): collapse path change logging with endpoint.handlePongConnLocked()
		de.c.logf("magicsock: disco: node %v %v now using %v mtu=%v", de.publicKey.ShortString(), de.discoShort(), maybeBest.epAddr, maybeBest.wireMTU)
		de.setBestAddrLocked(maybeBest)
		de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
	}
	de.publishDirectPathLocked(causeMutation, false)
}

func (de *endpoint) setBestAddrLocked(v addrQuality) {
	if v.vni.IsSet() {
		// A relay takes the best address: the silence window of the direct
		// address it replaces ends, so the publication that follows is a clear.
		// stopLivenessLocked reads bestAddr, so it runs before the assignment.
		de.stopLivenessLocked()
	}
	if v.epAddr != de.bestAddr.epAddr {
		de.lastProofAt = 0
		if v.ap.IsValid() {
			de.bestAddrSince = mono.Now()
		} else {
			de.bestAddrSince = 0
		}
		de.probeUDPLifetime.resetCycleEndpointLocked()

		// Reaching here, if we are upgrading from an invalid (missing) address
		// to a valid one, record metrics:
		if !de.bestAddr.ap.IsValid() && v.ap.IsValid() {
			// If we are using data from a cached netmap, increment the counter for peers established.
			isCached := de.c.usingCachedNetmap.Load()
			if isCached {
				metricCachedPeerContactDirect.Add(1)
			}
			// Regardless whether the netmap is cached, record how long it has
			// been since the endpoint was initialized.
			de.c.logf("[v1] magicsock: new contact: peer=%s usec=%d cached=%v via=direct",
				de.publicKey.ShortString(), int64(mono.Since(de.c.initializedAt)/time.Microsecond), isCached)
		}
	}
	de.bestAddr = v
}

const (
	// udpLifetimeProbeCliffSlack is how much slack to use relative to a
	// ProbeUDPLifetimeConfig.Cliffs duration in order to account for RTT,
	// scheduling jitter, buffers, etc. If the cliff is 10s, we attempt to probe
	// after 10s - 2s (8s) amount of inactivity.
	udpLifetimeProbeCliffSlack = time.Second * 2
	// udpLifetimeProbeSchedulingTolerance is how much of a difference can be
	// tolerated between a UDP lifetime probe scheduling target and when it
	// actually fired. This must be some fraction of udpLifetimeProbeCliffSlack.
	udpLifetimeProbeSchedulingTolerance = udpLifetimeProbeCliffSlack / 8
)

// probeUDPLifetime represents the configuration and state tied to probing UDP
// path lifetime. A probe "cycle" involves pinging the UDP path at various
// timeout cliffs, which are pre-defined durations of interest commonly used by
// NATs/firewalls as default stateful session timeout values. Cliffs are probed
// in ascending order. A "cycle" completes when all cliffs have received a pong,
// or when a ping times out. Cycles may extend across endpoint session lifetimes
// if they are disrupted by user traffic.
type probeUDPLifetime struct {
	// All fields are guarded by endpoint.mu. probeUDPLifetime methods are for
	// convenience.

	// config holds the probing configuration.
	config ProbeUDPLifetimeConfig

	// timer is nil when idle. A non-nil timer indicates we intend to probe a
	// timeout cliff in the future.
	timer *time.Timer

	// bestAddr contains the endpoint.bestAddr.epAddr at the time a cycle was
	// scheduled to start. A probing cycle is 1:1 with the current
	// endpoint.bestAddr.epAddr in the interest of simplicity. When
	// endpoint.bestAddr.epAddr changes, any active probing cycle will reset.
	bestAddr epAddr
	// cycleStartedAt contains the time at which the first cliff
	// (ProbeUDPLifetimeConfig.Cliffs[0]) was pinged for the current/last cycle.
	cycleStartedAt time.Time
	// cycleActive is true if a probing cycle is active, otherwise false.
	cycleActive bool
	// currentCliff represents the index into ProbeUDPLifetimeConfig.Cliffs for
	// the cliff that we are waiting to ping, or waiting on a pong/timeout.
	currentCliff int
	// lastTxID is the ID for the last ping that was sent.
	lastTxID stun.TxID
}

func (p *probeUDPLifetime) currentCliffDurationEndpointLocked() time.Duration {
	if p == nil {
		return 0
	}
	return p.config.Cliffs[p.currentCliff]
}

// cycleCompleteMaxCliffEndpointLocked records the max cliff (as an index of
// ProbeUDPLifetimeConfig.Cliffs) a probing cycle reached, i.e. received a pong
// for. A value < 0 indicates no cliff was reached. It is a no-op if the active
// configuration does not equal defaultProbeUDPLifetimeConfig.
func (p *probeUDPLifetime) cycleCompleteMaxCliffEndpointLocked(cliff int) {
	if !p.config.Equals(defaultProbeUDPLifetimeConfig) {
		return
	}
	switch {
	case cliff < 0:
		metricUDPLifetimeCycleCompleteNoCliffReached.Add(1)
	case cliff == 0:
		metricUDPLifetimeCycleCompleteAt10sCliff.Add(1)
	case cliff == 1:
		metricUDPLifetimeCycleCompleteAt30sCliff.Add(1)
	case cliff == 2:
		metricUDPLifetimeCycleCompleteAt60sCliff.Add(1)
	}
}

// resetCycleEndpointLocked resets the state contained in p to reflect an
// inactive cycle.
func (p *probeUDPLifetime) resetCycleEndpointLocked() {
	if p == nil {
		return
	}
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.cycleActive = false
	p.currentCliff = 0
	p.bestAddr = epAddr{}
}

// ProbeUDPLifetimeConfig represents the configuration for probing UDP path
// lifetime.
type ProbeUDPLifetimeConfig struct {
	// The timeout cliffs to probe. Values are in ascending order. Ascending
	// order is chosen over descending because we have limited opportunities to
	// probe. With a descending order we are stuck waiting for a new UDP
	// path/session if the first value times out. When that new path is
	// established is anyone's guess.
	Cliffs []time.Duration
	// CycleCanStartEvery represents the min duration between cycles starting
	// up.
	CycleCanStartEvery time.Duration
}

var (
	// defaultProbeUDPLifetimeConfig is the configuration that must be used
	// for UDP path lifetime probing until it can be wholly disseminated (not
	// just on/off) from upstream control components, and associated metrics
	// (metricUDPLifetime*) have lifetime management.
	//
	// TODO(#10928): support dynamic config via tailcfg.PeerCapMap.
	defaultProbeUDPLifetimeConfig = &ProbeUDPLifetimeConfig{
		Cliffs: []time.Duration{
			time.Second * 10,
			time.Second * 30,
			time.Second * 60,
		},
		CycleCanStartEvery: time.Hour * 24,
	}
)

// Equals returns true if b equals p, otherwise false. If both sides are nil,
// Equals returns true. If only one side is nil, Equals returns false.
func (p *ProbeUDPLifetimeConfig) Equals(b *ProbeUDPLifetimeConfig) bool {
	if p == b {
		return true
	}
	if (p == nil && b != nil) || (b == nil && p != nil) {
		return false
	}
	if !slices.Equal(p.Cliffs, b.Cliffs) {
		return false
	}
	if p.CycleCanStartEvery != b.CycleCanStartEvery {
		return false
	}
	return true
}

// Valid returns true if p is valid, otherwise false. p must be non-nil.
func (p *ProbeUDPLifetimeConfig) Valid() bool {
	if len(p.Cliffs) < 1 {
		// We need at least one cliff, otherwise there is nothing to probe.
		return false
	}
	if p.CycleCanStartEvery < 1 {
		// Probing must be constrained by a positive CycleCanStartEvery.
		return false
	}
	for i, c := range p.Cliffs {
		if c <= max(udpLifetimeProbeCliffSlack*2, heartbeatInterval) {
			// A timeout cliff less than or equal to twice
			// udpLifetimeProbeCliffSlack is invalid due to being effectively
			// zero when the cliff slack is subtracted from the cliff value at
			// scheduling time.
			//
			// A timeout cliff less or equal to the heartbeatInterval is also
			// invalid, as we may attempt to schedule on the tail end of the
			// last heartbeat tied to an active session.
			//
			// These values are constants, but max()'d in case they change in
			// the future.
			return false
		}
		if i == 0 {
			continue
		}
		if c <= p.Cliffs[i-1] {
			// Cliffs must be in ascending order.
			return false
		}
	}
	return true
}

// setProbeUDPLifetimeOn enables or disables probing of UDP path lifetime based
// on v. In the case of enablement defaultProbeUDPLifetimeConfig is used as the
// desired configuration.
func (de *endpoint) setProbeUDPLifetimeOn(v bool) {
	de.mu.Lock()
	if v {
		de.setProbeUDPLifetimeConfigLocked(defaultProbeUDPLifetimeConfig)
	} else {
		de.setProbeUDPLifetimeConfigLocked(nil)
	}
	de.mu.Unlock()
}

// setProbeUDPLifetimeConfigLocked sets the desired configuration for probing
// UDP path lifetime. Ownership of desired is passed to endpoint, it must not be
// mutated once this call is made. A nil value disables the feature. If desired
// is non-nil but desired.Valid() returns false this is a no-op.
func (de *endpoint) setProbeUDPLifetimeConfigLocked(desired *ProbeUDPLifetimeConfig) {
	if de.isWireguardOnly {
		return
	}
	if desired == nil {
		if de.probeUDPLifetime == nil {
			// noop, not currently configured or desired
			return
		}
		de.probeUDPLifetime.resetCycleEndpointLocked()
		de.probeUDPLifetime = nil
		return
	}
	if !desired.Valid() {
		return
	}
	if de.probeUDPLifetime != nil {
		if de.probeUDPLifetime.config.Equals(desired) {
			// noop, current config equals desired
			return
		}
		de.probeUDPLifetime.resetCycleEndpointLocked()
	} else {
		de.probeUDPLifetime = &probeUDPLifetime{}
	}
	p := de.probeUDPLifetime
	p.config = *desired
	p.resetCycleEndpointLocked()
}

// endpointDisco is the current disco key and short string for an endpoint for
// keys learned both from controlClient and via TSMP. Only one key is active at
// a time for sending.
//
// This structure is immutable.
type endpointDisco struct {
	controlKey   key.DiscoPublic // key learned via control for disco messages.
	tsmpKey      key.DiscoPublic // key learned via TSMP for disco messages.
	controlShort string          // ShortString of control learned key.
	tsmpShort    string          // ShortString of TSMP learned key.
	tsmpActive   bool
}

// key returns the disco key currently regarded as active or a zero key if
// endpointDisco is nil.
func (e *endpointDisco) key() key.DiscoPublic {
	if e == nil {
		return key.DiscoPublic{}
	}
	if e.tsmpActive {
		return e.tsmpKey
	}
	return e.controlKey
}

func (e *endpointDisco) keyFromControl() key.DiscoPublic {
	if e == nil {
		return key.DiscoPublic{}
	}
	return e.controlKey
}

func (e *endpointDisco) keyFromTSMP() key.DiscoPublic {
	if e == nil {
		return key.DiscoPublic{}
	}
	return e.tsmpKey
}

// tsmpIsActive reports whether the TSMP learned key is currently the active
// disco key. Safe to call on a nil receiver (returns false).
func (e *endpointDisco) tsmpIsActive() bool {
	if e == nil {
		return false
	}
	return e.tsmpActive
}

// shortString returns the ShortString of the key currently regarded as active
// or an empty string if endpointDisco is nil.
func (e *endpointDisco) shortString() string {
	if e == nil {
		return ""
	}
	if e.tsmpActive {
		return e.tsmpShort
	}
	return e.controlShort
}

type sentPing struct {
	to      epAddr
	at      mono.Time
	timer   *time.Timer // timeout timer
	purpose discoPingPurpose
	size    int                    // size of the disco message
	resCB   *pingResultAndCallback // or nil for internal use

	// refreshOnly is set under DirectPathRecovery when the ping timed out on a
	// live direct path: the entry stays until trustUDPAddrDuration after it was
	// sent so a late reply still renews the path, and it never calls resCB. See
	// discoPingTimeout.
	refreshOnly bool

	// suspectAfter is directPathSuspectAfterLocked when the ping left: how long
	// the path in use had to be unanswered by then to count as silent for this
	// ping's reply (directPathSilentLocked).
	suspectAfter time.Duration
}

// heldPong is a reply from another direct address, kept because the path in use
// was silent and Options.DirectPathProgress had not answered. takeHeldPong gives
// it the path on that answer, if the switch is still due. The zero value holds
// none.
type heldPong struct {
	addr         addrQuality // the replying address, as it would become bestAddr
	disco        key.DiscoPublic
	sentAt       mono.Time     // when its ping left
	at           mono.Time     // when it arrived
	suspectAfter time.Duration // the ping's
}

// endpointState is some state and history for a specific endpoint of
// a endpoint. (The subject is the endpoint.endpointState
// map key)
type endpointState struct {
	// all fields guarded by endpoint.mu

	// lastPing is the last (outgoing) ping time.
	lastPing mono.Time

	// lastPingBack is, under DirectPathRecovery, when a ping from this address
	// last got a ping back; zero if none.
	lastPingBack mono.Time

	// lastGotPing, if non-zero, means that this was an endpoint
	// that we learned about at runtime (from an incoming ping)
	// and that is not in the network map. If so, we keep the time
	// updated and use it to discard old candidates.
	lastGotPing time.Time

	// lastGotPingTxID contains the TxID for the last incoming ping. This is
	// used to de-dup incoming pings that we may see on both the raw disco
	// socket on Linux, and UDP socket. We cannot rely solely on the raw socket
	// disco handling due to https://github.com/tailscale/tailscale/issues/7078.
	lastGotPingTxID stun.TxID

	// callMeMaybeTime, if non-zero, is the time this endpoint
	// was advertised last via a call-me-maybe disco message.
	callMeMaybeTime time.Time

	recentPongs []pongReply // ring buffer up to pongHistoryCount entries
	recentPong  uint16      // index into recentPongs of most recent; older before, wrapped

	index int16 // index in nodecfg.Node.Endpoints; meaningless if lastGotPing non-zero
}

// clear removes all derived / probed state from an endpointState.
func (s *endpointState) clear() {
	*s = endpointState{
		index:       s.index,
		lastGotPing: s.lastGotPing,
	}
}

// pongHistoryCount is how many pongReply values we keep per endpointState
const pongHistoryCount = 64

type pongReply struct {
	latency time.Duration
	pongAt  mono.Time      // when we received the pong
	from    netip.AddrPort // the pong's src (usually same as endpoint map key)
	pongSrc netip.AddrPort // what they reported they heard
}

// EndpointChange is a structure containing information about changes made to a
// particular endpoint. This is not a stable interface and could change at any
// time.
type EndpointChange struct {
	When time.Time // when the change occurred
	What string    // what this change is
	From any       `json:",omitempty"` // information about the previous state
	To   any       `json:",omitempty"` // information about the new state
}

// shouldDeleteLocked reports whether we should delete this endpoint.
func (st *endpointState) shouldDeleteLocked() bool {
	switch {
	case !st.callMeMaybeTime.IsZero():
		return false
	case st.lastGotPing.IsZero():
		// This was an endpoint from the network map. Is it still in the network map?
		return st.index == indexSentinelDeleted
	default:
		// This was an endpoint discovered at runtime.
		return time.Since(st.lastGotPing) > sessionActiveTimeout
	}
}

// latencyLocked returns the most recent latency measurement, if any.
// endpoint.mu must be held.
func (st *endpointState) latencyLocked() (lat time.Duration, ok bool) {
	if len(st.recentPongs) == 0 {
		return 0, false
	}
	return st.recentPongs[st.recentPong].latency, true
}

// endpoint.mu must be held.
func (st *endpointState) addPongReplyLocked(r pongReply) {
	if n := len(st.recentPongs); n < pongHistoryCount {
		st.recentPong = uint16(n)
		st.recentPongs = append(st.recentPongs, r)
		return
	}
	i := st.recentPong + 1
	if i == pongHistoryCount {
		i = 0
	}
	st.recentPongs[i] = r
	st.recentPong = i
}

// deleteEndpointLocked reports whether it deletes ep. Recovery retains the
// current best for probing until the upstream ping timeout clears it.
func (de *endpoint) deleteEndpointLocked(why string, ep netip.AddrPort) bool {
	if de.c.directPathRecovery && de.bestAddr.epAddr == (epAddr{ap: ep}) {
		return false
	}
	de.debugUpdates.Add(EndpointChange{
		When: time.Now(),
		What: "deleteEndpointLocked-" + why,
		From: ep,
	})
	delete(de.endpointState, ep)
	asEpAddr := epAddr{ap: ep}
	if de.bestAddr.epAddr == asEpAddr {
		de.debugUpdates.Add(EndpointChange{
			When: time.Now(),
			What: "deleteEndpointLocked-bestAddr-" + why,
			From: de.bestAddr,
		})
		de.setBestAddrLocked(addrQuality{})
	}
	return true
}

// initFakeUDPAddr populates fakeWGAddr with a globally unique fake UDPAddr.
// The current implementation just uses the pointer value of de jammed into an IPv6
// address, but it could also be, say, a counter.
func (de *endpoint) initFakeUDPAddr() {
	var addr [16]byte
	addr[0] = 0xfd
	addr[1] = 0x00
	binary.BigEndian.PutUint64(addr[2:], uint64(reflect.ValueOf(de).Pointer()))
	de.fakeWGAddr = netip.AddrPortFrom(netip.AddrFrom16(addr).Unmap(), 12345)
}

// noteRouteLocked records, under DirectPathRecovery, that a packet to or from
// the peer used a route other than the direct bestAddr. addr is the address it
// used, and derpAddr is valid if a copy also went to the relay.
//
// de.mu must be held.
func (de *endpoint) noteRouteLocked(addr epAddr, derpAddr netip.AddrPort, now mono.Time) {
	if de.c.directPathRecovery && (derpAddr.IsValid() || !addr.isDirect() || addr != de.bestAddr.epAddr) {
		de.lastNonBestIOAt = max(de.lastNonBestIOAt, now)
	}
}

// noteRecvActivity records receive activity on de, and invokes
// Conn.noteRecvActivity no more than once every 10s, returning true if it
// was called, otherwise false.
func (de *endpoint) noteRecvActivity(src epAddr, now mono.Time) bool {
	if !hasUDPTransport {
		// Nothing to track; src is always our DERP home.
	} else if de.isWireguardOnly {
		de.mu.Lock()
		de.bestAddr.ap = src.ap
		de.bestAddrAt = now
		de.trustBestAddrUntil = now.Add(5 * time.Second)
		de.mu.Unlock()
	} else {
		// TODO(jwhited): subject to change as part of silent disco effort.
		// Necessary when heartbeat is disabled for the endpoint, otherwise we
		// kick off discovery disco pings every trustUDPAddrDuration and mirror
		// to DERP.
		de.mu.Lock()
		if de.heartbeatDisabled && de.bestAddr.epAddr == src {
			de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
		}
		de.noteRouteLocked(src, netip.AddrPort{}, now)
		de.mu.Unlock()
	}

	elapsed := now.Sub(de.lastRecvWG.Load())
	if elapsed > 10*time.Second {
		de.lastRecvWG.Store(now)
		return true
	}
	return false
}

func (de *endpoint) discoShort() string {
	return de.disco.Load().shortString()
}

// String exists purely so wireguard-go internals can log.Printf("%v")
// its internal conn.Endpoints and we don't end up with data races
// from fmt (via log) reading mutex fields and such.
func (de *endpoint) String() string {
	return fmt.Sprintf("magicsock.endpoint{%v, %v}", de.publicKey.ShortString(), de.discoShort())
}

func (de *endpoint) ClearSrc()           {}
func (de *endpoint) SrcToString() string { panic("unused") } // unused by wireguard-go
func (de *endpoint) SrcIP() netip.Addr   { panic("unused") } // unused by wireguard-go
func (de *endpoint) DstToString() string { return de.publicKeyHex }
func (de *endpoint) DstIP() netip.Addr   { return de.nodeAddr } // see tailscale/tailscale#6686
func (de *endpoint) DstToBytes() []byte  { return packIPPort(de.fakeWGAddr) }

// addrForSendLocked returns the address(es) that should be used for
// sending the next packet. Zero, one, or both of UDP address and DERP
// addr may be non-zero. If the endpoint is WireGuard only and does not have
// latency information, a bool is returned to indicate that the
// WireGuard latency discovery pings should be sent.
//
// de.mu must be held.
//
// TODO(val): Rewrite the addrFor*Locked() variations to share code.
func (de *endpoint) addrForSendLocked(now mono.Time, forceMirror bool) (udpAddr epAddr, derpAddr netip.AddrPort, sendWGPing bool) {
	udpAddr = de.bestAddr.epAddr

	if udpAddr.ap.IsValid() && !de.bestAddrUntrustedLocked(now) && !forceMirror {
		return udpAddr, netip.AddrPort{}, false
	}

	if hasUDPTransport && de.isWireguardOnly {
		// If the endpoint is wireguard-only, we don't have a DERP
		// address to send to, so we have to send to the UDP address.
		udpAddr, shouldPing := de.addrForWireGuardSendLocked(now)
		return udpAddr, netip.AddrPort{}, shouldPing
	}

	// udpAddr is nil, or untrusted, or caller forced mirroring. Send over DERP and
	// also UDP if available.
	return udpAddr, de.derpAddr, false
}

// addrForWireGuardSendLocked returns the address that should be used for
// sending the next packet. If a packet has never or not recently been sent to
// the endpoint, then a randomly selected address for the endpoint is returned,
// as well as a bool indicating that WireGuard discovery pings should be started.
// If the addresses have latency information available, then the address with the
// best latency is used.
//
// de.mu must be held.
func (de *endpoint) addrForWireGuardSendLocked(now mono.Time) (udpAddr epAddr, shouldPing bool) {
	if len(de.endpointState) == 0 {
		de.c.logf("magicsock: addrForSendWireguardLocked: [unexpected] no candidates available for endpoint")
		return udpAddr, false
	}

	// lowestLatency is a high duration initially, so we
	// can be sure we're going to have a duration lower than this
	// for the first latency retrieved.
	lowestLatency := time.Hour
	var oldestPing mono.Time
	for ipp, state := range de.endpointState {
		if oldestPing.IsZero() {
			oldestPing = state.lastPing
		} else if state.lastPing.Before(oldestPing) {
			oldestPing = state.lastPing
		}

		if latency, ok := state.latencyLocked(); ok {
			if latency < lowestLatency || latency == lowestLatency && ipp.Addr().Is6() {
				// If we have the same latency,IPv6 is prioritized.
				// TODO(catzkorn): Consider a small increase in latency to use
				// IPv6 in comparison to IPv4, when possible.
				lowestLatency = latency
				udpAddr.ap = ipp
			}
		}
	}
	needPing := len(de.endpointState) > 1 && now.Sub(oldestPing) > wireguardPingInterval

	if !udpAddr.ap.IsValid() {
		candidates := slicesx.MapKeys(de.endpointState)

		// Randomly select an address to use until we retrieve latency information
		// and give it a short trustBestAddrUntil time so we avoid flapping between
		// addresses while waiting on latency information to be populated.
		udpAddr.ap = candidates[rand.IntN(len(candidates))]
	}

	de.bestAddr.epAddr = epAddr{ap: udpAddr.ap}
	// Only extend trustBestAddrUntil by one second to avoid packet
	// reordering and/or CPU usage from random selection during the first
	// second. We should receive a response due to a WireGuard handshake in
	// less than one second in good cases, in which case this will be then
	// extended to 15 seconds.
	de.trustBestAddrUntil = now.Add(time.Second)
	return udpAddr, needPing
}

// addrForPingSizeLocked returns the address(es) that should be used for sending
// the next ping. It will only return addrs with a large enough path MTU to
// permit a ping payload of size bytes to be delivered (DERP is always one such
// addr as it is a TCP connection). If it returns a zero-value udpAddr, then we
// should continue probing the MTU of all paths to this endpoint. Zero, one, or
// both of the returned UDP address and DERP address may be non-zero.
//
// de.mu must be held.
func (de *endpoint) addrForPingSizeLocked(now mono.Time, size int) (udpAddr epAddr, derpAddr netip.AddrPort) {
	if size == 0 {
		udpAddr, derpAddr, _ = de.addrForSendLocked(now, false)
		return
	}

	udpAddr = de.bestAddr.epAddr
	pathMTU := de.bestAddr.wireMTU
	requestedMTU := pingSizeToPktLen(size, udpAddr)
	mtuOk := requestedMTU <= pathMTU

	if udpAddr.ap.IsValid() && mtuOk {
		if !de.bestAddrUntrustedLocked(now) {
			return udpAddr, netip.AddrPort{}
		}
		// We had a bestAddr with large enough MTU but it expired, so
		// send both to it and DERP.
		return udpAddr, de.derpAddr
	}

	// The UDP address isn't valid or it doesn't have a path MTU big enough
	// for the packet. Return a zero-value udpAddr to signal that we should
	// keep probing the path MTU to all addresses for this endpoint, and a
	// valid DERP addr to signal that we should also send via DERP.
	return epAddr{}, de.derpAddr
}

// maybeProbeUDPLifetimeLocked returns an afterInactivityFor duration and true
// if de is a candidate for UDP path lifetime probing in the future, otherwise
// false.
func (de *endpoint) maybeProbeUDPLifetimeLocked() (afterInactivityFor time.Duration, maybe bool) {
	p := de.probeUDPLifetime
	if p == nil {
		return afterInactivityFor, false
	}
	if !de.bestAddr.ap.IsValid() {
		return afterInactivityFor, false
	}
	epDisco := de.disco.Load()
	if epDisco == nil {
		// peer does not support disco
		return afterInactivityFor, false
	}
	// We compare disco keys, which may have a shorter lifetime than node keys
	// since disco keys reset on startup. This has the desired side effect of
	// shuffling probing probability where the local node ends up with a large
	// key value lexicographically relative to the other nodes it tends to
	// communicate with. If de's disco key changes, the cycle will reset.
	if de.c.discoAtomic.Public().Compare(epDisco.key()) >= 0 {
		// lower disco pub key node probes higher
		return afterInactivityFor, false
	}
	if !p.cycleActive && time.Since(p.cycleStartedAt) < p.config.CycleCanStartEvery {
		// This is conservative as it doesn't account for afterInactivityFor use
		// by the caller, potentially delaying the start of the next cycle. We
		// assume the cycle could start immediately following
		// maybeProbeUDPLifetimeLocked(), regardless of the value of
		// afterInactivityFor relative to latest packets in/out time.
		return afterInactivityFor, false
	}
	afterInactivityFor = p.currentCliffDurationEndpointLocked() - udpLifetimeProbeCliffSlack
	if afterInactivityFor < 0 {
		// shouldn't happen
		return afterInactivityFor, false
	}
	return afterInactivityFor, true
}

// heartbeatForLifetimeVia represents the scheduling source of
// endpoint.heartbeatForLifetime().
type heartbeatForLifetimeVia string

const (
	heartbeatForLifetimeViaSessionInactive heartbeatForLifetimeVia = "session-inactive"
	heartbeatForLifetimeViaPongRx          heartbeatForLifetimeVia = "pong-rx"
	heartbeatForLifetimeViaSelf            heartbeatForLifetimeVia = "self"
)

// scheduleHeartbeatForLifetimeLocked schedules de.heartbeatForLifetime to fire
// in the future (after). The caller must describe themselves in the via arg.
func (de *endpoint) scheduleHeartbeatForLifetimeLocked(after time.Duration, via heartbeatForLifetimeVia) {
	p := de.probeUDPLifetime
	if p == nil {
		return
	}
	de.c.dlogf("[v1] magicsock: disco: scheduling UDP lifetime probe for cliff=%v via=%v to %v (%v)",
		p.currentCliffDurationEndpointLocked(), via, de.publicKey.ShortString(), de.discoShort())
	p.bestAddr = de.bestAddr.epAddr
	p.timer = time.AfterFunc(after, de.heartbeatForLifetime)
	if via == heartbeatForLifetimeViaSelf {
		metricUDPLifetimeCliffsRescheduled.Add(1)
	} else {
		metricUDPLifetimeCliffsScheduled.Add(1)
	}
}

// heartbeatForLifetime sends a disco ping recorded locally with a purpose of
// pingHeartbeatForUDPLifetime to de if de.bestAddr has remained stable, and it
// has been inactive for a duration that is within the error bounds for current
// lifetime probing cliff. Alternatively it may reschedule itself into the
// future, which is one of three scheduling sources. The other scheduling
// sources are de.runHeartbeat() and de.probeUDPLifetimeCliffDoneLocked().
func (de *endpoint) heartbeatForLifetime() {
	de.mu.Lock()
	defer de.checkExitNodeResponsiveness()
	defer de.mu.Unlock()
	defer de.reportExitNodeHeartbeatStateLocked()
	p := de.probeUDPLifetime
	if p == nil || p.timer == nil {
		// We raced with a code path trying to p.timer.Stop() us. Give up early
		// in the interest of simplicity. If p.timer.Stop() happened in
		// de.runHeartbeat() presumably because of recent packets in/out we *could*
		// still probe here, and it would be meaningful, but the time logic
		// below would reschedule as-is.
		return
	}
	p.timer = nil
	if !p.bestAddr.ap.IsValid() || de.bestAddr.epAddr != p.bestAddr {
		// best path changed
		p.resetCycleEndpointLocked()
		return
	}
	afterInactivityFor, ok := de.maybeProbeUDPLifetimeLocked()
	if !ok {
		p.resetCycleEndpointLocked()
		return
	}
	inactiveFor := mono.Now().Sub(max(de.lastRecvUDPAny.Load(), de.lastSendAny))
	delta := afterInactivityFor - inactiveFor
	if delta.Abs() > udpLifetimeProbeSchedulingTolerance {
		if delta < 0 {
			// We missed our opportunity. We can resume this cliff at the tail
			// end of another session.
			metricUDPLifetimeCliffsMissed.Add(1)
			return
		} else {
			// We need to wait longer before sending a ping. This can happen for
			// a number of reasons, which are described in more detail in
			// de.runHeartbeat().
			de.scheduleHeartbeatForLifetimeLocked(delta, heartbeatForLifetimeViaSelf)
			return
		}
	}
	if p.currentCliff == 0 {
		p.cycleStartedAt = time.Now()
		p.cycleActive = true
	}
	de.c.dlogf("[v1] magicsock: disco: sending disco ping for UDP lifetime probe cliff=%v to %v (%v)",
		p.currentCliffDurationEndpointLocked(), de.publicKey.ShortString(), de.discoShort())
	de.startDiscoPingLocked(de.bestAddr.epAddr, mono.Now(), pingHeartbeatForUDPLifetime, 0, nil)
}

// canDirectPathProbeLocked reports whether the peer may be probed under
// DirectPathRecovery, which it never may while the Conn has no private key. It
// gates the probe timer, the pings when a silence window ends, the pings to an
// endpoint that the network map or an incoming ping brings, the ping back to
// an incoming ping and the takeover from a silent path. A rebind, a data send, a
// CLI ping and a CallMeMaybe ping without asking it.
//
// de.mu must be held.
func (de *endpoint) canDirectPathProbeLocked() bool {
	return de.c.directPathRecovery && de.c.havePrivateKey.Load() && hasUDPTransport &&
		!de.isWireguardOnly && !de.expired && !de.heartbeatDisabled && !de.removed && !de.c.closing.Load()
}

// armHeartbeatLocked replaces heartBeatTimer with one that runs a heartbeat
// after d, so an endpoint never has two. It does nothing for a removed endpoint.
//
// de.mu must be held.
func (de *endpoint) armHeartbeatLocked(d time.Duration) {
	if de.removed {
		return
	}
	de.stopHeartbeatLocked()
	gen := de.heartbeatGen
	de.heartBeatTimer = time.AfterFunc(d, func() { de.runHeartbeat(gen) })
}

// stopHeartbeatLocked stops heartBeatTimer. It also turns a callback that has
// already fired and is waiting for de.mu into a no-op.
//
// de.mu must be held.
func (de *endpoint) stopHeartbeatLocked() {
	de.heartbeatGen++
	if de.heartBeatTimer != nil {
		de.heartBeatTimer.Stop()
		de.heartBeatTimer = nil
	}
}

// markRemoved retires an endpoint that peerMap is dropping, so a caller that
// still holds it cannot arm its timer again. stopAndReset does not: it also
// runs on endpoints that stay in peerMap.
func (de *endpoint) markRemoved() {
	de.mu.Lock()
	defer de.mu.Unlock()
	de.removed = true
	de.stopHeartbeatLocked()
}

// jitterDuration returns d moved uniformly by up to a fifth either way.
func jitterDuration(d time.Duration) time.Duration {
	span := d / 5                      //nolint:mnd // a fifth: the +/-20% jitter
	return d - span + rand.N(2*span+1) //nolint:gosec // timer jitter needs no secure randomness
}

// directPathCadenceLocked is the probe cadence of a trusted direct path at now.
//
// de.mu must be held.
func (de *endpoint) directPathCadenceLocked(now mono.Time) time.Duration {
	if de.dataActiveLocked(now) {
		return directPathActiveInterval
	}
	return directPathIdleInterval
}

// directPathSuspectAfterLocked is how long, at now, a trusted direct path goes
// unanswered before it is suspect: its cadence plus directPathActiveInterval.
//
// de.mu must be held.
func (de *endpoint) directPathSuspectAfterLocked(now mono.Time) time.Duration {
	return de.directPathCadenceLocked(now) + directPathActiveInterval
}

// directPathSuspectLocked reports whether a trusted direct path has been without
// a pong for directPathSuspectAfterLocked.
//
// de.mu must be held.
func (de *endpoint) directPathSuspectLocked(now mono.Time) bool {
	return now.Sub(de.bestAddrAt) >= de.directPathSuspectAfterLocked(now)
}

// directPathSilentLocked reports whether the trusted direct path in use had
// already gone silent at sent and has not answered since: neither a pong nor
// acknowledged data had answered on it for suspectAfter, the
// directPathSuspectAfterLocked of that time. Another direct address that answers
// a ping sent then may take its place even if betterAddr prefers the path in
// use; with Options.DirectPathProgress set, a reply that is not betterAddr first
// waits for progressAnsweredLocked. It is false for a peer that is not probed,
// whose path goes unanswered unasked.
//
// It judges when the ping was sent, not when its reply came, so that the time a
// reply spends queued does not add to the silence. Where both addresses share a
// deep queue, a ping of the path in use that left before the other address's
// ping is, unless lost, answered first, and that answer ends the silence.
//
// de.mu must be held.
func (de *endpoint) directPathSilentLocked(now, sent mono.Time, suspectAfter time.Duration) bool {
	return de.canDirectPathProbeLocked() && de.directTrustedLocked(now) &&
		sent.Sub(max(de.bestAddrAt, de.lastProofAt)) >= suspectAfter
}

// progressAnsweredLocked reports whether Options.DirectPathProgress, if set, has
// returned from a call made since the path in use had been unanswered for
// suspectAfter: acknowledged data that would end that silence is then counted.
//
// de.mu must be held.
func (de *endpoint) progressAnsweredLocked(suspectAfter time.Duration) bool {
	return de.c.directPathProgress == nil ||
		de.progressAskedAt.Sub(max(de.bestAddrAt, de.lastProofAt)) >= suspectAfter
}

// takeHeldPong gives the path in use to the address of heldPong, if
// Options.DirectPathProgress has now answered and all that let the reply take
// over still holds. The trust runs from when the reply arrived.
//
// It takes de.mu itself. No lock of the Conn or the endpoint may be held.
func (de *endpoint) takeHeldPong() {
	de.mu.Lock()
	defer de.mu.Unlock()
	now := mono.Now()
	held := de.heldPong
	if held.sentAt.IsZero() || !de.progressAnsweredLocked(held.suspectAfter) {
		return
	}
	de.heldPong = heldPong{}
	if de.endpointState[held.addr.ap] == nil || held.addr.epAddr == de.bestAddr.epAddr ||
		held.sentAt.Before(de.effectiveFreshAfterLocked(now)) ||
		!de.directPathSilentLocked(now, held.sentAt, held.suspectAfter) {
		return
	}
	de.c.logf("magicsock: disco: node %v %v now using %v mtu=%v", de.publicKey.ShortString(), de.discoShort(),
		held.addr.epAddr, held.addr.wireMTU)
	de.debugUpdates.Add(EndpointChange{
		When: time.Now(),
		What: "takeHeldPong-bestAddr-update",
		From: de.bestAddr,
		To:   held.addr,
	})
	de.setBestAddrLocked(held.addr)
	de.bestAddrAt = now
	de.trustBestAddrUntil = held.at.Add(trustUDPAddrDuration)
	de.pathDisco = held.disco
	de.liveUntil = held.at.Add(directPathSilenceWindow)
	de.armSilenceTimerLocked(de.bestAddr.epAddr, now, de.liveUntil)
	de.publishDirectPathLocked(causeDirectPong, true)
}

// nextDirectPathProbeIntervalLocked returns the jittered delay until the next
// probe and advances idleBackoff. A trusted path is probed at the active or idle
// cadence, or at the suspect cadence once it has been silent too long. With no
// trusted path, a peer with recent data is probed at the idle cadence and any
// other peer backs off.
//
// de.mu must be held.
func (de *endpoint) nextDirectPathProbeIntervalLocked(now mono.Time) time.Duration {
	active := de.dataActiveLocked(now)
	switch {
	case de.directTrustedLocked(now):
		de.idleBackoff = 0
		if de.directPathSuspectLocked(now) {
			return jitterDuration(directPathSuspectInterval)
		}
		return jitterDuration(de.directPathCadenceLocked(now))
	case active:
		de.idleBackoff = 0
		return jitterDuration(directPathIdleInterval)
	default:
		de.idleBackoff = min(max(2*de.idleBackoff, directPathIdleInterval), discoPingInterval)
		return jitterDuration(de.idleBackoff)
	}
}

// rearmDirectPathProbeLocked arms the probe timer at the delay the endpoint's
// state calls for now, if the peer may be probed.
//
// de.mu must be held.
func (de *endpoint) rearmDirectPathProbeLocked(now mono.Time) {
	if de.canDirectPathProbeLocked() {
		de.armHeartbeatLocked(de.nextDirectPathProbeIntervalLocked(now))
	}
}

// syncDirectPathProbeLocked makes the probe timer match whether the peer may be
// probed: it stops the timer if not, and arms it if it is not running. It does
// nothing without DirectPathRecovery.
//
// de.mu must be held.
func (de *endpoint) syncDirectPathProbeLocked() {
	switch {
	case !de.c.directPathRecovery:
	case !de.canDirectPathProbeLocked():
		de.stopHeartbeatLocked()
	case de.heartBeatTimer == nil:
		de.rearmDirectPathProbeLocked(mono.Now())
	default: // it is running, as it should be
	}
}

// wakeDirectPathProbeLocked is for an event that says the peer may be reachable
// again. It ends an idle backoff, arms the timer if it is not running, and pulls
// a backed-off delay in to directPathIdleInterval. A timer already running at
// that cadence or faster is not pushed back. With Options.DirectPathProgress
// set, a suspect path asks for acknowledged data at once, or once the call that
// an earlier event started has returned.
//
// de.mu must be held.
func (de *endpoint) wakeDirectPathProbeLocked(now mono.Time) {
	if !de.canDirectPathProbeLocked() {
		return
	}
	// With DirectPathProgress set, a reply to the event's pings that is not
	// betterAddr takes over from a trusted silent path only after an answer, so
	// this does not leave the question to the next tick.
	if sentAfter, ask := de.progressFloorLocked(now); ask {
		if de.progressAsking {
			de.progressOwed = true
		} else {
			de.progressAsking = true
			go de.askDirectPathProgress(sentAfter)
		}
	}
	backedOff := de.idleBackoff > directPathIdleInterval
	de.idleBackoff = 0
	switch {
	case de.heartBeatTimer == nil:
		de.rearmDirectPathProbeLocked(now)
	case backedOff:
		de.armHeartbeatLocked(jitterDuration(directPathIdleInterval))
	default: // it is already running fast enough
	}
}

// probeDirectPathLocked is one tick of the probe timer under DirectPathRecovery:
// it sends the tick's pings and arms the next one, for as long as the peer may
// be probed, however long ago it last sent anything. ask reports whether the
// caller, once it holds no lock, asks Options.DirectPathProgress for a pair sent
// after sentAfter.
//
// de.mu must be held.
func (de *endpoint) probeDirectPathLocked() (sentAfter time.Time, ask bool) {
	if !de.canDirectPathProbeLocked() {
		return time.Time{}, false
	}
	now := mono.Now()
	if de.directTrustedLocked(now) {
		de.startDiscoPingLocked(de.bestAddr.epAddr, now, pingHeartbeat, 0, nil)
		if de.wantFullPingLocked(now) {
			de.sendDiscoPingsLocked(now, true)
		}
	} else {
		de.probeUntrustedPathLocked(now)
	}
	de.rearmDirectPathProbeLocked(now)
	return de.progressFloorLocked(now)
}

// progressFloorLocked reports whether a probe tick or a wake at now asks
// Options.DirectPathProgress, and if so the send time a pair must be later than.
// Only a trusted direct path that is suspect asks.
//
// de.mu must be held.
func (de *endpoint) progressFloorLocked(now mono.Time) (sentAfter time.Time, ask bool) {
	if de.c.directPathProgress == nil || !de.directTrustedLocked(now) || de.bestAddrSince.IsZero() ||
		!de.directPathSuspectLocked(now) {
		return time.Time{}, false
	}
	// An unset bound is zero, which max never picks over bestAddrSince.
	floor := max(de.bestAddrSince, de.effectiveFreshAfterLocked(now), de.lastNonBestIOAt,
		now.Add(-directPathLateReplyHorizon))
	// The wall clock is read first, so sentAfter is never later than floor,
	// however long the pause between the two reads.
	tNow := time.Now()
	mAfter := mono.Now()
	return tNow.Add(-mAfter.Sub(floor)), true
}

// askDirectPathProgress makes the call that an event started, and one more after
// each call during which another event came, while the path still calls for one.
// One runs per endpoint.
//
// It takes de.mu itself. No lock of the Conn or the endpoint may be held.
func (de *endpoint) askDirectPathProgress(sentAfter time.Time) {
	for floor, ask := sentAfter, true; ask; {
		de.pollDirectPathProgress(floor)
		de.mu.Lock()
		ask = de.progressOwed && de.canDirectPathProbeLocked()
		if ask {
			floor, ask = de.progressFloorLocked(mono.Now())
		}
		de.progressOwed, de.progressAsking = false, ask
		de.mu.Unlock()
	}
}

// pollDirectPathProgress asks Options.DirectPathProgress for a pair sent after
// sentAfter and, if every gate accepts it, extends the trust in the direct best
// address from the pair's receipt time. It moves neither bestAddrAt nor the
// latency, so the path stays suspect and is pinged at that rate until a pong.
// Whatever it returns, a reply held for the answer is then judged.
//
// It takes de.mu itself. No lock of the Conn or the endpoint may be held.
func (de *endpoint) pollDirectPathProgress(sentAfter time.Time) {
	asked := mono.Now()
	sentAt, recvAt, paired := de.c.directPathProgress(de.publicKey, sentAfter)
	var sent, recv mono.Time
	if paired {
		sent, recv, paired = convertProgressTimes(sentAt, recvAt)
	}
	defer de.takeHeldPong() // runs once the lock below is released
	de.mu.Lock()
	defer de.mu.Unlock()
	// Read under the lock, so that a wait for it cannot revive a window that
	// ended meanwhile.
	now := mono.Now()
	de.progressAskedAt = max(de.progressAskedAt, asked)
	if paired && de.progressRefusalLocked(now, sent, recv) == "" {
		de.liveUntil = recv.Add(directPathSilenceWindow)
		de.trustBestAddrUntil = max(de.trustBestAddrUntil, recv.Add(trustUDPAddrDuration))
		de.lastProofAt = max(de.lastProofAt, recv)
		de.armSilenceTimerLocked(de.bestAddr.epAddr, now, de.liveUntil)
		de.publishDirectPathLocked(causeDirectProgress, false)
	}
}

// progressRefusalLocked names the first gate that keeps a progress pair, sent at
// sent and acknowledged at recv, from extending the direct path at now. It
// returns "" if every gate accepts the pair.
//
// de.mu must be held.
func (de *endpoint) progressRefusalLocked(now, sent, recv mono.Time) string {
	freshAfter := de.effectiveFreshAfterLocked(now)
	switch {
	case !de.c.directPathRecovery || !hasUDPTransport || de.removed || de.expired || de.c.closing.Load():
		return "closed"
	case !de.directTrustedLocked(now):
		return "not_trusted"
	case de.bestAddrSince.IsZero() || !sent.After(de.bestAddrSince):
		return "best_since"
	case !freshAfter.IsZero() && !sent.After(freshAfter):
		return "fresh_after"
	case !de.lastNonBestIOAt.IsZero() && !sent.After(de.lastNonBestIOAt):
		return "non_best_io"
	case now.Sub(sent) >= directPathLateReplyHorizon:
		return "horizon"
	case de.endpointState[de.bestAddr.ap] == nil:
		return "endpoint_state"
	case !recv.Add(directPathSilenceWindow).After(max(de.liveUntil, now)):
		return "not_newer"
	default:
		return ""
	}
}

// convertProgressTimes converts a progress pair to mono.Time. It refuses a pair
// that is unset, out of order or in the future, and, where time.Now carries a
// monotonic clock reading, one without it: a wall time moves with a clock step.
// Neither result is later than its exact instant, so a pause between the two
// clock reads cannot lift a pair over a gate or lengthen a window.
func convertProgressTimes(sentAt, recvAt time.Time) (sent, recv mono.Time, ok bool) {
	if sentAt.IsZero() || recvAt.IsZero() || sentAt.After(recvAt) {
		return 0, 0, false
	}
	mBefore := mono.Now()
	tNow := time.Now()
	// time.Now has no monotonic reading under testing/synctest, where nothing
	// is required of the pair.
	if hasMonotonicClock(tNow) && (!hasMonotonicClock(sentAt) || !hasMonotonicClock(recvAt)) {
		return 0, 0, false
	}
	if recvAt.After(tNow) {
		return 0, 0, false
	}
	return mBefore.Add(-tNow.Sub(sentAt)), mBefore.Add(-tNow.Sub(recvAt)), true
}

// hasMonotonicClock reports whether t carries a monotonic clock reading, which
// Round(0) strips.
func hasMonotonicClock(t time.Time) bool {
	return t != t.Round(0) //nolint:revive // time-equal: Equal ignores the monotonic reading this asks about
}

// probeUntrustedPathLocked sends a tick's pings while no direct address is
// trusted. It keeps a trusted UDP peer relay path alive and pings every
// candidate. Once discoPingInterval has passed since the peer was last asked to
// call back, it asks again: neither steady sends nor other recent pings can put
// that off.
//
// de.mu must be held.
func (de *endpoint) probeUntrustedPathLocked(now mono.Time) {
	if de.bestAddr.vni.IsSet() && de.bestAddrTrustedLocked(now) {
		de.startDiscoPingLocked(de.bestAddr.epAddr, now, pingHeartbeat, 0, nil)
	}
	if de.lastCallMeMaybe.IsZero() || now.Sub(de.lastCallMeMaybe) >= discoPingInterval {
		for _, st := range de.endpointState {
			st.lastPing = 0
		}
		de.sendDiscoPingsLocked(now, true)
	} else {
		de.pingCandidatesLocked(now, maps.Keys(de.endpointState))
	}
	if buildfeatures.HasNATTraversal && de.wantUDPRelayPathDiscoveryLocked(now) {
		de.discoverUDPRelayPathsLocked(now)
	}
}

// runHeartbeat keeps the best UDP path alive, kicks off discovery of other
// paths, or schedules the probing of UDP path lifetime on the tail end of an
// active session. Without DirectPathRecovery it runs every heartbeatInterval
// while the session is active; with it, probeDirectPathLocked sets the pace.
// gen is the heartbeatGen its timer was armed under: a callback that another arm
// or stop has replaced does nothing.
func (de *endpoint) runHeartbeat(gen uint64) {
	de.mu.Lock()
	if gen != de.heartbeatGen {
		de.mu.Unlock()
		return
	}
	// Registered before the other defers, so it runs after them, with no lock
	// held.
	var progressSentAfter time.Time
	var askProgress bool
	defer func() {
		if askProgress {
			de.pollDirectPathProgress(progressSentAfter)
		}
	}()
	// Record endpoint state, unlock, then inspect WireGuard counters.
	defer de.checkExitNodeResponsiveness()
	defer de.mu.Unlock()
	defer de.reportExitNodeHeartbeatStateLocked()
	defer de.publishDirectPathLocked(causeMutation, false) // sendDiscoPingsLocked can delete the best address

	if de.probeUDPLifetime != nil && de.probeUDPLifetime.timer != nil {
		de.probeUDPLifetime.timer.Stop()
		de.probeUDPLifetime.timer = nil
	}
	de.stopHeartbeatLocked()

	if de.heartbeatDisabled {
		// If control override to disable heartBeatTimer set, return early.
		return
	}

	if de.c.directPathRecovery {
		progressSentAfter, askProgress = de.probeDirectPathLocked()
		return
	}

	if de.lastSendExt.IsZero() {
		// Shouldn't happen.
		return
	}

	now := mono.Now()
	if now.Sub(de.lastSendExt) > sessionActiveTimeout {
		// Session's idle. Stop heartbeating.
		de.c.dlogf("[v1] magicsock: disco: ending heartbeats for idle session to %v (%v)", de.publicKey.ShortString(), de.discoShort())
		if !buildfeatures.HasNATTraversal {
			return
		}
		if afterInactivityFor, ok := de.maybeProbeUDPLifetimeLocked(); ok {
			// This is the best place to best effort schedule a probe of UDP
			// path lifetime in the future as it loosely translates to "UDP path
			// is inactive".
			//
			// Note: wireguard-go schedules a WireGuard keepalive packet (by
			// default, not tied to persistent keepalive feature) 10 seconds in
			// the future after receiving an authenticated data packet. It's
			// typically only sent by one side based on how the WireGuard state
			// machine controls the timer. So, if we are on the receiving end of
			// that keepalive, de.lastSendExt won't move, assuming there is no
			// other user-generated traffic. This is one reason why we perform
			// a more granular check of the last packets in/out time, below, as
			// a WireGuard keepalive may have fallen somewhere within the
			// sessionActiveTimeout window. heartbeatForLifetime will also
			// perform a similar check, and reschedule as necessary.
			inactiveFor := now.Sub(max(de.lastSendAny, de.lastRecvUDPAny.Load()))
			after := afterInactivityFor - inactiveFor
			if after < 0 {
				// shouldn't happen
				return
			}
			de.scheduleHeartbeatForLifetimeLocked(after, heartbeatForLifetimeViaSessionInactive)
		}
		return
	}

	udpAddr, _, _ := de.addrForSendLocked(now, false)
	if udpAddr.ap.IsValid() {
		// We have a preferred path. Ping that every 'heartbeatInterval'.
		de.startDiscoPingLocked(udpAddr, now, pingHeartbeat, 0, nil)
	}

	if de.wantFullPingLocked(now) {
		de.sendDiscoPingsLocked(now, true)
	}

	if buildfeatures.HasNATTraversal && de.wantUDPRelayPathDiscoveryLocked(now) {
		de.discoverUDPRelayPathsLocked(now)
	}

	de.armHeartbeatLocked(heartbeatInterval)
}

// setHeartbeatDisabled sets heartbeatDisabled to the provided value.
func (de *endpoint) setHeartbeatDisabled(v bool) {
	de.mu.Lock()
	defer de.mu.Unlock()
	de.heartbeatDisabled = v
	// Re-enabled, the peer's probe timer is armed, and no ping is sent here;
	// disabled, the timer stops. Both do nothing without DirectPathRecovery.
	de.wakeDirectPathProbeLocked(mono.Now())
	de.syncDirectPathProbeLocked()
}

// discoverUDPRelayPathsLocked starts UDP relay path discovery.
func (de *endpoint) discoverUDPRelayPathsLocked(now mono.Time) {
	de.lastUDPRelayPathDiscovery = now
	lastBest := de.bestAddr
	lastBestIsTrusted := de.bestAddrTrustedLocked(mono.Now())
	de.c.relayManager.startUDPRelayPathDiscoveryFor(de, lastBest, lastBestIsTrusted)
}

// wantUDPRelayPathDiscoveryLocked reports whether we should kick off UDP relay
// path discovery.
func (de *endpoint) wantUDPRelayPathDiscoveryLocked(now mono.Time) bool {
	if runtime.GOOS == "js" {
		return false
	}
	if !de.c.relayManager.hasPeerRelayServers.Load() {
		// Changes in this value between its access and a call to
		// [endpoint.discoverUDPRelayPathsLocked] are fine, we will eventually
		// do the "right" thing during future path discovery. The worst case is
		// we suppress path discovery for the current cycle, or we unnecessarily
		// call into [relayManager] and do some wasted work.
		return false
	}
	if !de.relayCapable {
		return false
	}
	if de.directTrustedLocked(now) {
		return false
	}
	if !de.lastUDPRelayPathDiscovery.IsZero() && now.Sub(de.lastUDPRelayPathDiscovery) < discoverUDPRelayPathsInterval {
		return false
	}
	// TODO(jwhited): consider applying 'goodEnoughLatency' suppression here,
	//  but not until we have a strategy for triggering CallMeMaybeVia regularly
	//  and/or enabling inbound packets to act as a UDP relay path discovery
	//  trigger, otherwise clients without relay servers may fall off a UDP
	//  relay path and never come back. They are dependent on the remote side
	//  regularly TX'ing CallMeMaybeVia, which currently only happens as part
	//  of full UDP relay path discovery.
	if de.bestAddrUntrustedLocked(now) {
		return true
	}
	if !de.lastUDPRelayPathDiscovery.IsZero() && now.Sub(de.lastUDPRelayPathDiscovery) >= upgradeUDPRelayInterval {
		return true
	}
	return false
}

// wantFullPingLocked reports whether we should ping to all our peers looking for
// a better path.
//
// de.mu must be held.
func (de *endpoint) wantFullPingLocked(now mono.Time) bool {
	if runtime.GOOS == "js" {
		return false
	}
	if !de.bestAddr.isDirect() || de.lastFullPing.IsZero() {
		return true
	}
	if de.bestAddrUntrustedLocked(now) {
		return true
	}
	if de.bestAddr.latency <= goodEnoughLatency {
		return false
	}
	if now.Sub(de.lastFullPing) >= upgradeUDPDirectInterval {
		return true
	}
	return false
}

func (de *endpoint) noteTxActivityExtTriggerLocked(now mono.Time) {
	de.lastSendExt = now
	if de.heartBeatTimer != nil {
		return
	}
	if de.c.directPathRecovery {
		de.rearmDirectPathProbeLocked(now)
	} else if hasUDPTransport && !de.heartbeatDisabled {
		de.armHeartbeatLocked(heartbeatInterval)
	}
}

// noteSendDataLocked records an outgoing data packet. One that ends an idle
// spell moves the probe timer to the cadence of a peer with recent data at once.
//
// de.mu must be held.
func (de *endpoint) noteSendDataLocked(now mono.Time) {
	wasActive := de.dataActiveLocked(now)
	de.lastSendData = now
	if !wasActive {
		de.rearmDirectPathProbeLocked(now)
	}
}

// MaxDiscoPingSize is the largest useful ping message size that we
// can send - the maximum packet size minus the IPv4 and UDP headers.
var MaxDiscoPingSize = tstun.MaxPacketSize - 20 - 8

type pingResultAndCallback struct {
	taken atomic.Bool // first CompareAndSwamp from false to true takes ownership of res
	res   *ipnstate.PingResult
	cb    func(*ipnstate.PingResult)
}

func (p *pingResultAndCallback) reply() bool {
	return p != nil && p.taken.CompareAndSwap(false, true)
}

// discoPing starts a disco-level ping for the "tailscale ping" command (or other
// callers, such as c2n). res is value to call cb with, already partially
// filled. cb must be called at most once. Once called, ownership of res passes to cb.
func (de *endpoint) discoPing(res *ipnstate.PingResult, size int, cb func(*ipnstate.PingResult)) {
	de.mu.Lock()
	defer de.mu.Unlock()

	if de.expired {
		res.Err = errExpired.Error()
		cb(res)
		return
	}
	if size > MaxDiscoPingSize {
		res.Err = errPingTooBig.Error()
		cb(res)
		return
	}

	resCB := &pingResultAndCallback{res: res, cb: cb}

	now := mono.Now()
	udpAddr, derpAddr := de.addrForPingSizeLocked(now, size)

	if derpAddr.IsValid() {
		de.startDiscoPingLocked(epAddr{ap: derpAddr}, now, pingCLI, size, resCB)
	}

	switch {
	case udpAddr.ap.IsValid() && de.bestAddrTrustedLocked(now):
		// We have a "trusted" direct OR peer relay address, ping it.
		de.startDiscoPingLocked(udpAddr, now, pingCLI, size, resCB)
		if !udpAddr.vni.IsSet() {
			// If the path is direct we do not want to fallthrough to pinging
			// all candidate direct paths, otherwise "tailscale ping" results to
			// a node on the local network can look like they're bouncing
			// between, say 10.0.0.0/8 and the peer's IPv6 address, both 1ms
			// away, and it's random who replies first. cb() is called with the
			// first reply, vs background path discovery that is subject to
			// betterAddr() comparison and hysteresis
			break
		}
		// If the trusted path is via a peer relay we want to fallthrough in
		// order to also try all candidate direct paths.
		fallthrough
	default:
		// Ping all candidate direct paths and start peer relay path discovery,
		// if appropriate. This work overlaps with what [de.runHeartbeat] will
		// periodically fire when it calls [de.sendDiscoPingsLocked] and
		// [de.discoveryUDPRelayPathsLocked], but a user-initiated [pingCLI] is
		// a "do it now" operation that should not be subject to
		// [heartbeatInterval] tick or [discoPingInterval] rate-limiting.
		for ep := range de.endpointState {
			de.startDiscoPingLocked(epAddr{ap: ep}, now, pingCLI, size, resCB)
		}
		if buildfeatures.HasNATTraversal && de.wantUDPRelayPathDiscoveryLocked(now) {
			de.discoverUDPRelayPathsLocked(now)
		}
	}
}

var (
	errExpired     = errors.New("peer's node key has expired")
	errNoUDPOrDERP = errors.New("no UDP or DERP addr")
	errPingTooBig  = errors.New("ping size too big")
)

func (de *endpoint) send(flow int, buffs [][]byte, offset int, forceMirror bool) error {
	return de.sendData(flow, buffs, offset, forceMirror, nil)
}

// sendTrain is send for a train of datagrams in one buffer. See [Conn.SendSegments].
func (de *endpoint) sendTrain(flow int, tr *segTrain) error {
	return de.sendData(flow, nil, packet.GeneveFixedHeaderLength, false, tr)
}

// sendData is the body of send and sendTrain. Exactly one of buffs and train is
// set. A train leaves as one GSO message when the best path allows it; on any
// other path its datagrams are copied into separate buffers with
// [segTrain.split], which then take the route buffs would.
//
//nolint:funlen,gocognit // upstream's send body, kept whole here, is past both limits on its own
func (de *endpoint) sendData(flow int, buffs [][]byte, offset int, forceMirror bool, train *segTrain) error {
	de.mu.Lock()
	if de.expired {
		de.mu.Unlock()
		return errExpired
	}

	now := mono.Now()
	de.noteSendDataLocked(now)
	udpAddr, derpAddr, startWGPing := de.addrForSendLocked(now, forceMirror)
	// Marked here, before any of these datagrams is written.
	de.noteRouteLocked(udpAddr, derpAddr, now)

	if !hasUDPTransport {
		// There are no UDP paths to discover; everything goes over DERP.
	} else if de.isWireguardOnly {
		if startWGPing {
			de.sendWireGuardOnlyPingsLocked(now)
		}
	} else if !udpAddr.isDirect() || de.bestAddrUntrustedLocked(now) {
		de.sendDiscoPingsLocked(now, true)
		de.publishDirectPathLocked(causeMutation, false) // only this arm can delete the best address
		if buildfeatures.HasNATTraversal && de.wantUDPRelayPathDiscoveryLocked(now) {
			de.discoverUDPRelayPathsLocked(now)
		}
	}
	de.noteTxActivityExtTriggerLocked(now)
	de.lastSendAny = now
	de.mu.Unlock()

	if !udpAddr.ap.IsValid() && !derpAddr.IsValid() {
		// Make a last ditch effort to see if we have a DERP route for them. If
		// they contacted us over DERP and we don't know their UDP endpoints or
		// their DERP home, we can at least assume they're reachable over the
		// DERP they used to contact us.
		if rid := de.c.fallbackDERPRegionForPeer(de.publicKey); rid != 0 {
			derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, uint16(rid))
		} else {
			return errNoUDPOrDERP
		}
	}
	var err error
	numPackets, txBytes := len(buffs), 0
	if train != nil {
		numPackets, txBytes = train.datagrams(), len(train.b)
	}
	// datagrams returns buffs, first copying train into separate buffers if that
	// is not done yet.
	var split *splitBuffs
	defer func() {
		if split != nil {
			split.release()
		}
	}()
	datagrams := func() [][]byte {
		if train != nil && split == nil {
			split = train.split()
			buffs = split.buffs
		}
		return buffs
	}
	if hasUDPTransport && udpAddr.ap.IsValid() {
		sent := false
		if train != nil {
			sent, err = de.c.sendUDPTrain(flow, udpAddr, train)
		}
		if !sent {
			_, err = de.c.sendUDPBatch(flow, udpAddr, datagrams(), offset)
		}

		// If the error is known to indicate that the endpoint is no longer
		// usable, clear the endpoint statistics so that the next send will
		// re-evaluate the best endpoint.
		if err != nil && isBadEndpointErr(err) {
			de.noteBadEndpoint(udpAddr)
		}

		if train == nil {
			for _, b := range buffs {
				txBytes += len(b[offset:])
			}
		}

		switch {
		case udpAddr.ap.Addr().Is4():
			if udpAddr.vni.IsSet() {
				de.c.metrics.outboundPacketsPeerRelayIPv4Total.Add(int64(numPackets))
				de.c.metrics.outboundBytesPeerRelayIPv4Total.Add(int64(txBytes))
			} else {
				de.c.metrics.outboundPacketsIPv4Total.Add(int64(numPackets))
				de.c.metrics.outboundBytesIPv4Total.Add(int64(txBytes))
			}
		case udpAddr.ap.Addr().Is6():
			if udpAddr.vni.IsSet() {
				de.c.metrics.outboundPacketsPeerRelayIPv6Total.Add(int64(numPackets))
				de.c.metrics.outboundBytesPeerRelayIPv6Total.Add(int64(txBytes))
			} else {
				de.c.metrics.outboundPacketsIPv6Total.Add(int64(numPackets))
				de.c.metrics.outboundBytesIPv6Total.Add(int64(txBytes))
			}
		}

		// TODO(raggi): needs updating for accuracy, as in error conditions we may have partial sends.
		if update := de.c.connCounter.Load(); err == nil && update != nil {
			update(0, netip.AddrPortFrom(de.nodeAddr, 0), udpAddr.ap, numPackets, txBytes, false)
		}
	}
	if derpAddr.IsValid() {
		allOk := true
		var txBytes int
		for _, buff := range datagrams() {
			buff = buff[offset:]
			const isDisco = false
			const isGeneveEncap = false
			ok, _ := de.c.sendAddr(derpAddr, de.publicKey, buff, isDisco, isGeneveEncap)
			txBytes += len(buff)
			if !ok {
				allOk = false
			}
		}

		if update := de.c.connCounter.Load(); update != nil {
			update(0, netip.AddrPortFrom(de.nodeAddr, 0), derpAddr, numPackets, txBytes, false)
		}
		if allOk {
			return nil
		}
	}
	return err
}

// probeUDPLifetimeCliffDoneLocked is called when a disco
// pingHeartbeatForUDPLifetime is being cleaned up. result contains the reason
// for the cleanup, txid contains the ping's txid.
// probeUDPLifetimeCliffDoneLocked may schedule another
// pingHeartbeatForUDPLifetime in the future if there is another cliff remaining
// for the current probing cycle.
func (de *endpoint) probeUDPLifetimeCliffDoneLocked(result discoPingResult, txid stun.TxID) {
	p := de.probeUDPLifetime
	if p == nil || !p.cycleActive || de.probeUDPLifetime.timer != nil || txid != p.lastTxID {
		// Probing may have been disabled while heartbeats were in flight. This
		// can also be a duplicate or late arriving result.
		return
	}
	metricUDPLifetimeCliffsCompleted.Add(1)
	if result != discoPongReceived || p.currentCliff >= len(p.config.Cliffs)-1 {
		maxCliffIndex := p.currentCliff
		if result != discoPongReceived {
			maxCliffIndex = p.currentCliff - 1
		}
		var maxCliffDuration time.Duration
		if maxCliffIndex >= 0 {
			maxCliffDuration = p.config.Cliffs[maxCliffIndex]
		}
		p.cycleCompleteMaxCliffEndpointLocked(maxCliffIndex)
		de.c.dlogf("[v1] magicsock: disco: UDP lifetime probe cycle completed max cliff=%v for %v (%v)",
			maxCliffDuration, de.publicKey.ShortString(), de.discoShort())
		metricUDPLifetimeCyclesCompleted.Add(1)
		p.resetCycleEndpointLocked()
	} else {
		p.currentCliff++
		if after, ok := de.maybeProbeUDPLifetimeLocked(); ok {
			de.scheduleHeartbeatForLifetimeLocked(after, heartbeatForLifetimeViaPongRx)
		}
	}
}

func (de *endpoint) discoPingTimeout(txid stun.TxID) {
	de.mu.Lock()
	defer de.mu.Unlock()
	sp, ok := de.sentPing[txid]
	if !ok {
		return
	}
	now := mono.Now()
	bestUntrusted := de.bestAddrUntrustedLocked(now)
	// Ending an elapsed silence window is onSilenceExpiry's job, and it may
	// still be waiting for de.mu. Clearing the best address first would end the
	// window without the revalidation and the fresh STUN endpoints it asks for.
	expiryPending := !de.liveUntil.IsZero() && !now.Before(de.liveUntil)
	if sp.to == de.bestAddr.epAddr && bestUntrusted && !expiryPending {
		// A ping sent before the best address was last confirmed, by a pong or a
		// progress pair, says nothing about the path that confirmation proved:
		// under DirectPathRecovery its timeout leaves the best address for the
		// recovery that is running.
		if !de.c.directPathRecovery || !sp.at.Before(max(de.bestAddrAt, de.lastProofAt)) {
			de.clearBestAddrLocked()
			de.publishDirectPathLocked(causeMutation, false)
		}
	}
	if debugDisco() || !de.bestAddr.ap.IsValid() || bestUntrusted {
		de.c.dlogf("[v1] magicsock: disco: timeout waiting for pong %x from %v (%v, %v)", txid[:6], sp.to, de.publicKey.ShortString(), de.discoShort())
	}
	if de.keepForLateReplyLocked(txid, sp, now) {
		return
	}
	de.removeSentDiscoPingLocked(txid, sp, discoPingTimedOut)
}

// keepForLateReplyLocked keeps ping after its timeout as a refresh-only entry
// until directPathLateReplyHorizon after it was sent, and reports whether it did.
//
// A live direct path whose queue delays its replies past the ping timeout is
// still working: its late reply renews the silence window, but resCB's timeout
// has passed, so no callback runs. Only a ping that proves nothing else about
// the path is kept: a heartbeat or CLI ping to the current direct best address,
// sent after the current recovery episode began and after bestAddr took its
// current address.
//
// de.mu must be held.
func (de *endpoint) keepForLateReplyLocked(txid stun.TxID, ping sentPing, now mono.Time) bool {
	if !de.c.directPathRecovery || ping.refreshOnly ||
		(ping.purpose != pingCLI && ping.purpose != pingHeartbeat) ||
		!de.directTrustedLocked(now) || ping.to != de.bestAddr.epAddr ||
		ping.at.Before(de.effectiveFreshAfterLocked(now)) ||
		de.bestAddrSince.IsZero() || ping.at.Before(de.bestAddrSince) {
		return false
	}
	rem := ping.at.Add(directPathLateReplyHorizon).Sub(now)
	if rem <= 0 {
		return false
	}
	ping.resCB = nil
	ping.refreshOnly = true
	ping.timer = time.AfterFunc(rem, func() { de.expireRefreshPing(txid) })
	de.sentPing[txid] = ping
	return true
}

// expireRefreshPing drops a refresh-only ping that no reply answered. It never
// touches the path: the silence window decides that.
func (de *endpoint) expireRefreshPing(txid stun.TxID) {
	de.mu.Lock()
	defer de.mu.Unlock()
	if sp, ok := de.sentPing[txid]; ok && sp.refreshOnly {
		de.removeSentDiscoPingLocked(txid, sp, discoPingTimedOut)
	}
}

// forgetDiscoPing is called when a ping fails to send.
func (de *endpoint) forgetDiscoPing(txid stun.TxID) {
	de.mu.Lock()
	defer de.mu.Unlock()
	if sp, ok := de.sentPing[txid]; ok {
		de.removeSentDiscoPingLocked(txid, sp, discoPingFailed)
	}
}

// discoPingResult represents the result of an attempted disco ping send
// operation.
type discoPingResult int

const (
	discoPingResultUnknown discoPingResult = iota
	discoPingFailed
	discoPingTimedOut
	discoPongReceived
)

func (de *endpoint) removeSentDiscoPingLocked(txid stun.TxID, sp sentPing, result discoPingResult) {
	// Stop the timer for the case where sendPing failed to write to UDP.
	// In the case of a timer already having fired, this is a no-op:
	sp.timer.Stop()
	if buildfeatures.HasNATTraversal && sp.purpose == pingHeartbeatForUDPLifetime {
		de.probeUDPLifetimeCliffDoneLocked(result, txid)
	}
	delete(de.sentPing, txid)
}

// poly1305AuthenticatorSize is the size, in bytes, of a poly1305 authenticator.
// It's the same as golang.org/x/crypto/poly1305.TagSize, but that
// page is deprecated and we only need this one constant, so we copy it.
const poly1305AuthenticatorSize = 16

// discoPingSize is the size of a complete disco ping packet, without any padding.
const discoPingSize = len(disco.Magic) + key.DiscoPublicRawLen + disco.NonceLen +
	poly1305AuthenticatorSize + disco.MessageHeaderLen + disco.PingLen

// sendDiscoPing sends a ping with the provided txid to ep using de's discoKey. size
// is the desired disco message size, including all disco headers but excluding IP/UDP
// headers.
//
// The caller (startDiscoPingLocked) should've already recorded the ping in
// sentPing and set up the timer.
//
// The caller should use de.discoKey as the discoKey argument.
// It is passed in so that sendDiscoPing doesn't need to lock de.mu.
func (de *endpoint) sendDiscoPing(ep epAddr, discoKey key.DiscoPublic, txid stun.TxID, size int, logLevel discoLogLevel) {
	size = min(size, MaxDiscoPingSize)
	padding := max(size-discoPingSize, 0)

	sent, _ := de.c.sendDiscoMessage(ep, de.publicKey, discoKey, &disco.Ping{
		TxID:    [12]byte(txid),
		NodeKey: de.c.publicKeyAtomic.Load(),
		Padding: padding,
	}, logLevel)
	if !sent {
		de.forgetDiscoPing(txid)
		return
	}

	if size != 0 {
		metricSentDiscoPeerMTUProbes.Add(1)
		metricSentDiscoPeerMTUProbeBytes.Add(int64(pingSizeToPktLen(size, ep)))
	}
}

// discoPingPurpose is the reason why a discovery ping message was sent.
type discoPingPurpose int

//go:generate go run tailscale.com/cmd/addlicense -file discopingpurpose_string.go go run golang.org/x/tools/cmd/stringer -type=discoPingPurpose -trimprefix=ping
const (
	// pingDiscovery means that purpose of a ping was to see if a
	// path was valid.
	pingDiscovery discoPingPurpose = iota

	// pingHeartbeat means that purpose of a ping was whether a
	// peer was still there.
	pingHeartbeat

	// pingCLI means that the user is running "tailscale ping"
	// from the CLI. These types of pings can go over DERP.
	pingCLI

	// pingHeartbeatForUDPLifetime means that the purpose of a ping was to
	// discover whether the UDP path was still active through any and all
	// stateful middleboxes involved.
	pingHeartbeatForUDPLifetime
)

// startDiscoPingLocked sends a disco ping to ep in a separate goroutine. resCB,
// if non-nil, means that a caller external to the magicsock package internals
// is interested in the result (such as a CLI "tailscale ping" or a c2n ping
// request, etc)
func (de *endpoint) startDiscoPingLocked(ep epAddr, now mono.Time, purpose discoPingPurpose, size int, resCB *pingResultAndCallback) {
	if runtime.GOOS == "js" {
		return
	}
	if debugNeverDirectUDP() && !ep.vni.IsSet() && ep.ap.Addr() != tailcfg.DerpMagicIPAddr {
		return
	}
	if de.c.skipLocalCandidate(ep) {
		return
	}
	epDisco := de.disco.Load()
	if epDisco == nil {
		return
	}
	if purpose != pingCLI &&
		!ep.vni.IsSet() { // de.endpointState is only relevant for direct/non-vni epAddr's
		st, ok := de.endpointState[ep.ap]
		if !ok {
			// Shouldn't happen. But don't ping an endpoint that's
			// not active for us.
			de.c.logf("magicsock: disco: [unexpected] attempt to ping no longer live endpoint %v", ep)
			return
		}
		st.lastPing = now
	}

	// If we are doing a discovery ping or a CLI ping with no specified size
	// to a non DERP address, then probe the MTU. Otherwise just send the
	// one specified ping.

	// Default to sending a single ping of the specified size
	sizes := []int{size}
	if de.c.PeerMTUEnabled() {
		isDerp := ep.ap.Addr() == tailcfg.DerpMagicIPAddr
		if !isDerp && ((purpose == pingDiscovery) || (purpose == pingCLI && size == 0)) {
			de.c.dlogf("[v1] magicsock: starting MTU probe")
			sizes = mtuProbePingSizesV4
			if ep.ap.Addr().Is6() {
				sizes = mtuProbePingSizesV6
			}
		}
	}

	logLevel := discoLog
	if purpose == pingHeartbeat {
		logLevel = discoVerboseLog
	}
	if purpose == pingCLI {
		de.noteTxActivityExtTriggerLocked(now)
	}
	de.lastSendAny = now
	for _, s := range sizes {
		txid := stun.NewTxID()
		de.sentPing[txid] = sentPing{
			to:      ep,
			at:      now,
			timer:   time.AfterFunc(pingTimeoutDuration, func() { de.discoPingTimeout(txid) }),
			purpose: purpose,
			resCB:   resCB,
			size:    s,

			suspectAfter: de.directPathSuspectAfterLocked(now),
		}
		if purpose == pingHeartbeatForUDPLifetime && de.probeUDPLifetime != nil {
			de.probeUDPLifetime.lastTxID = txid
		}
		go de.sendDiscoPing(ep, epDisco.key(), txid, s, logLevel)
	}
}

// sendDiscoPingsLocked starts pinging all of ep's direct endpoints.
// Sibling of discoverUDPRelayPathsLocked for udprelay.
func (de *endpoint) sendDiscoPingsLocked(now mono.Time, sendCallMeMaybe bool) {
	if debugNeverDirectUDP() {
		return // skip when direct UDP is disabled
	}
	de.lastFullPing = now
	var sentAny bool
	for ep, st := range de.endpointState {
		if st.shouldDeleteLocked() && de.deleteEndpointLocked("sendPingsLocked", ep) {
			continue
		}
		if runtime.GOOS == "js" {
			continue
		}
		if !st.lastPing.IsZero() && now.Sub(st.lastPing) < discoPingInterval {
			continue
		}

		firstPing := !sentAny
		sentAny = true

		if firstPing && sendCallMeMaybe {
			de.c.dlogf("[v1] magicsock: disco: send, starting discovery for %v (%v)", de.publicKey.ShortString(), de.discoShort())
		}

		de.startDiscoPingLocked(epAddr{ap: ep}, now, pingDiscovery, 0, nil)
	}
	derpAddr := de.derpAddr
	if buildfeatures.HasNATTraversal && sentAny && sendCallMeMaybe && derpAddr.IsValid() {
		// Have our magicsock.Conn figure out its STUN endpoint (if
		// it doesn't know already) and then send a CallMeMaybe
		// message to our peer via DERP informing them that we've
		// sent so our firewall ports are probably open and now
		// would be a good time for them to connect.
		de.lastCallMeMaybe = now
		go de.c.enqueueCallMeMaybe(derpAddr, de)
	}
}

// sendWireGuardOnlyPingsLocked evaluates all available addresses for
// a WireGuard only endpoint and initiates an ICMP ping for useable
// addresses.
func (de *endpoint) sendWireGuardOnlyPingsLocked(now mono.Time) {
	if !hasUDPTransport {
		return
	}

	// Normally we only send pings at a low rate as the decision to start
	// sending a ping sets bestAddrAtUntil with a reasonable time to keep trying
	// that address, however, if that code changed we may want to be sure that
	// we don't ever send excessive pings to avoid impact to the client/user.
	if !now.After(de.lastFullPing.Add(10 * time.Second)) {
		return
	}
	de.lastFullPing = now

	for ipp := range de.endpointState {
		if ipp.Addr().Is4() && de.c.noV4.Load() {
			continue
		}
		if ipp.Addr().Is6() && de.c.noV6.Load() {
			continue
		}

		go de.sendWireGuardOnlyPing(ipp, now)
	}
}

// sendWireGuardOnlyPing sends a ICMP ping to a WireGuard only address to
// discover the latency.
func (de *endpoint) sendWireGuardOnlyPing(ipp netip.AddrPort, now mono.Time) {
	ctx, cancel := context.WithTimeout(de.c.connCtx, 5*time.Second)
	defer cancel()

	de.setLastPing(ipp, now)

	addr := &net.IPAddr{
		IP:   net.IP(ipp.Addr().AsSlice()),
		Zone: ipp.Addr().Zone(),
	}

	p := de.c.getPinger()
	if p == nil {
		de.c.logf("[v2] magicsock: sendWireGuardOnlyPingLocked: pinger is nil")
		return
	}

	latency, err := p.Send(ctx, addr, nil)
	if err != nil {
		de.c.logf("[v2] magicsock: sendWireGuardOnlyPingLocked: %s", err)
		return
	}

	de.mu.Lock()
	defer de.mu.Unlock()

	state, ok := de.endpointState[ipp]
	if !ok {
		return
	}
	state.addPongReplyLocked(pongReply{
		latency: latency,
		pongAt:  now,
		from:    ipp,
		pongSrc: netip.AddrPort{}, // We don't know this.
	})
}

// setLastPing sets lastPing on the endpointState to now.
func (de *endpoint) setLastPing(ipp netip.AddrPort, now mono.Time) {
	de.mu.Lock()
	defer de.mu.Unlock()
	state, ok := de.endpointState[ipp]
	if !ok {
		return
	}
	state.lastPing = now
}

// updateDiscoKey replaces the controlClient learned disco key for de.
// It updates only the control-provided key and keeps any TSMP-provided key material.
//
// Active-key precedence is recomputed from the snapshot loaded on each CAS
// attempt:
//   - an unchanged nonzero control key, with control already active, is a no-op
//   - a zero control key falls back to the TSMP key as active
//   - a distinct TSMP key that is already active stays preferred
//   - a changed nonzero control key that replaces an old control key equal to
//     the active TSMP key becomes active (that advertisement is the restarted
//     peer's previous key)
//   - otherwise the new control key is preferred
//
// Should both keys be zero, nil out the saved key.
//
// It reports whether the stored disco state changed. If it reports true, the
// caller must call [changedActiveDiscoLocked] to reset the disco connection.
func (de *endpoint) updateDiscoKey(key key.DiscoPublic) bool {
	for {
		old := de.disco.Load()
		// Nothing to update
		if old == nil && key.IsZero() {
			return false
		}
		// Control key did not change and control is already active
		if old.keyFromControl() == key && !old.tsmpIsActive() && !key.IsZero() {
			return false
		}
		// Fresh snapshot each attempt so a failed CAS cannot reuse a decision
		// computed from a replaced disco state.
		epDisco := &endpointDisco{}
		if old != nil {
			epDisco.tsmpKey = old.tsmpKey
			epDisco.tsmpShort = old.tsmpShort
			switch {
			case key.IsZero():
				// Control was removed; send with the TSMP key if we have one.
				epDisco.tsmpActive = true
			case old.tsmpActive && old.controlKey == old.tsmpKey && key != old.controlKey:
				// Peer restarted. The active TSMP key is the retired control
				// key, so elect the new control key as the active one.
				epDisco.tsmpActive = false
			default:
				epDisco.tsmpActive = old.tsmpActive
			}
		}
		if !key.IsZero() {
			epDisco.controlKey = key
			epDisco.controlShort = key.ShortString()
		}
		// We have no key material, nil out key.
		if epDisco.controlKey.IsZero() && epDisco.tsmpKey.IsZero() {
			epDisco = nil
		}
		if de.disco.CompareAndSwap(old, epDisco) {
			de.logKeyChange(old, epDisco, "controlClientUpdate")
			return true
		}
	}
}

// updateTSMPDiscoKey replaces the TSMP learned disco key for de.
// Update only the TSMP-provided key, leaving any existing control key as-is.
// If the new TSMP key is zero, switch back to using the control key if it
// exists; otherwise mark the new TSMP key as preferred.
// Should both keys be zero, nil out the saved key.
// The loop here ensures another update did not occur during the interval
// between load and store (based on pointer identity).
//
// Returns wether the active was swapped to the TSMP key, or if the TSMP key
// changed. If the key has changed, call [changedActiveDiscoLocked] to reset
// state of the disco connection.
func (de *endpoint) updateTSMPDiscoKey(key key.DiscoPublic) bool {
	epDisco := &endpointDisco{}
	for {
		old := de.disco.Load()
		// Nothing to update
		if old == nil && key.IsZero() {
			return false
		}
		// TSMP key did not change and TSMP is already active
		if old.keyFromTSMP() == key && old.tsmpIsActive() && !key.IsZero() {
			return false
		}
		if old != nil {
			epDisco.controlKey = old.controlKey
			epDisco.controlShort = old.controlShort
			epDisco.tsmpActive = !key.IsZero()
		}
		if !key.IsZero() {
			epDisco.tsmpKey = key
			epDisco.tsmpShort = key.ShortString()
			epDisco.tsmpActive = true
		}
		// We have no key material, nil out key.
		if epDisco.controlKey.IsZero() && epDisco.tsmpKey.IsZero() {
			epDisco = nil
		}

		// At this point, we know the relevant parts have changed enough to make an
		// update.
		if de.disco.CompareAndSwap(old, epDisco) {
			de.logKeyChange(old, epDisco, "tsmpUpdate")
			return true
		}
	}
}

func (de *endpoint) logKeyChange(oldDisco, newDisco *endpointDisco, reason string) {
	if oldDisco.key().IsZero() {
		return
	}

	de.c.logf("[v1] magicsock: disco: node %s changed key from %s to %s, tsmpActive=%t -> %t, reason=%s",
		de.publicKey.ShortString(), oldDisco.key(), newDisco.key(),
		oldDisco.tsmpIsActive(), newDisco.tsmpIsActive(), reason)
}

// sawDiscoKeyTestHook is a test only hook to create a race on writing to
// [disco]. It is never safe to use outside the contexts of tests.
var sawDiscoKeyTestHook func()

// checkAndUpdateDiscoKey reports whether key is one of the known disco keys
// for de. If so, and it's not already the active disco key for de, it is
// made the active key. In either case, the resulting disco key bundle for
// de is returned (it may be nil, if de has no disco keys).
func (de *endpoint) checkAndUpdateDiscoKey(key key.DiscoPublic) (*endpointDisco, bool) {
	epDisco := &endpointDisco{}
	for {
		current := de.disco.Load()
		if current == nil {
			return nil, false
		}

		if !current.key().IsZero() && current.key() == key {
			return current, true
		}

		inactiveKey := bools.IfElse(current.tsmpActive, current.keyFromControl(),
			current.keyFromTSMP())

		// No reason to swap to a zero key or not the key we are seeing.
		if inactiveKey.IsZero() || inactiveKey != key {
			return current, false
		}

		// Hook used for testing update conflict for the CompareAndSwap operation.
		// Only used in testing, not safe to use in production.
		if sawDiscoKeyTestHook != nil {
			sawDiscoKeyTestHook()
		}

		// We have seen the inactive key, swap to that one as being active.
		epDisco.controlKey = current.controlKey
		epDisco.controlShort = current.controlShort
		epDisco.tsmpKey = current.tsmpKey
		epDisco.tsmpShort = current.tsmpShort
		epDisco.tsmpActive = !current.tsmpActive
		if de.disco.CompareAndSwap(current, epDisco) {
			de.mu.Lock()
			de.changedActiveDiscoLocked()
			de.publishDirectPathLocked(causeMutation, false)
			de.mu.Unlock()
			de.logKeyChange(current, epDisco, "keySeen")
			return epDisco, true
		} else {
			// The struct changed under us, run the search again.
			continue
		}
	}
}

// changedActiveDiscoLocked invalidates the current disco path for a re-probe,
// but keeps the bestAddr so data keeps flowing until a new path is confirmed.
//
// de.mu must be held.
func (de *endpoint) changedActiveDiscoLocked() {
	de.stopLivenessLocked()
	if de.c.directPathRecovery && de.bestAddr.ap.IsValid() {
		// The same address may validate under the new key, and nothing sent
		// before the change may count for it. A peer with no address keeps
		// nothing across the change, and a new peer's first key arrives here:
		// it must not start a recovery episode.
		de.freshAfter = max(de.freshAfter, mono.Now())
	}
	de.trustBestAddrUntil = 0
	de.invalidateDiscoPathLocked()
}

// updateFromNode updates the endpoint based on a tailcfg.Node from a NetMap
// update. The node is assumed to originate from the control client from the
// perspective of discoKey management.
func (de *endpoint) updateFromNode(n tailcfg.NodeView, heartbeatDisabled bool, probeUDPLifetimeEnabled bool) {
	if !n.Valid() {
		panic("nil node when updating endpoint")
	}
	de.mu.Lock()
	defer de.mu.Unlock()
	defer de.publishDirectPathLocked(causeMutation, false)

	de.heartbeatDisabled = heartbeatDisabled
	if buildfeatures.HasNATTraversal {
		if probeUDPLifetimeEnabled {
			de.setProbeUDPLifetimeConfigLocked(defaultProbeUDPLifetimeConfig)
		} else {
			de.setProbeUDPLifetimeConfigLocked(nil)
		}
	}
	de.expired = n.Expired()

	discoKey := de.disco.Load().keyFromControl()

	discoChanged := discoKey != n.DiscoKey()
	if discoChanged {
		de.c.logf("[v1] magicsock: disco: node %s changed control learned key from %s to %s",
			de.publicKey.ShortString(), discoKey, n.DiscoKey())
		key := n.DiscoKey()
		if de.updateDiscoKey(key) {
			de.changedActiveDiscoLocked()
		}
		de.debugUpdates.Add(EndpointChange{
			When: time.Now(),
			What: "updateFromNode-disco-key-changed",
		})
	}
	if n.HomeDERP() == 0 {
		if de.derpAddr.IsValid() {
			de.debugUpdates.Add(EndpointChange{
				When: time.Now(),
				What: "updateFromNode-remove-DERP",
				From: de.derpAddr,
			})
		}
		de.derpAddr = netip.AddrPort{}
	} else {
		newDerp := netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, uint16(n.HomeDERP()))
		if de.derpAddr != newDerp {
			de.debugUpdates.Add(EndpointChange{
				When: time.Now(),
				What: "updateFromNode-DERP",
				From: de.derpAddr,
				To:   newDerp,
			})
		}
		de.derpAddr = newDerp
	}

	newEndpoints := false
	if hasUDPTransport {
		newEndpoints = de.setEndpointsLocked(n.Endpoints())
	}

	de.relayCapable = capVerIsRelayCapable(n.Cap())

	// A disco key change never stops the probe timer. Nothing here does
	// anything without DirectPathRecovery.
	if discoChanged || newEndpoints {
		de.wakeDirectPathProbeLocked(mono.Now())
	}
	de.syncDirectPathProbeLocked()
}

// setEndpointsLocked replaces the peer's network map endpoints and reports
// whether any of them is new.
func (de *endpoint) setEndpointsLocked(eps interface {
	All() iter.Seq2[int, netip.AddrPort]
},
) bool {
	for _, st := range de.endpointState {
		st.index = indexSentinelDeleted // assume deleted until updated in next loop
	}

	var newIpps []netip.AddrPort
	for i, ipp := range eps.All() {
		if i > math.MaxInt16 {
			// Seems unlikely.
			break
		}
		if !ipp.IsValid() {
			de.c.logf("magicsock: bogus netmap endpoint from %v", eps)
			continue
		}
		if st, ok := de.endpointState[ipp]; ok {
			st.index = int16(i)
		} else {
			de.endpointState[ipp] = &endpointState{index: int16(i)}
			newIpps = append(newIpps, ipp)
		}
	}
	if len(newIpps) > 0 {
		de.debugUpdates.Add(EndpointChange{
			When: time.Now(),
			What: "updateFromNode-new-Endpoints",
			To:   newIpps,
		})
		if de.canDirectPathProbeLocked() {
			targets := newIpps
			if !slices.Contains(targets, de.bestAddr.ap) {
				targets = append(targets, de.bestAddr.ap)
			}
			de.pingCandidatesLocked(mono.Now(), slices.Values(targets))
		}
	}

	// Now delete anything unless it's still in the network map or
	// was a recently discovered endpoint.
	for ep, st := range de.endpointState {
		if st.shouldDeleteLocked() {
			de.deleteEndpointLocked("updateFromNode", ep)
		}
	}
	return len(newIpps) > 0
}

// addCandidateEndpoint adds ep as an endpoint to which we should send
// future pings. If there is an existing endpointState for ep, and forRxPingTxID
// matches the last received ping TxID, this function reports true, otherwise
// false.
//
// This is called once we've already verified that we got a valid
// discovery message from de via ep.
func (de *endpoint) addCandidateEndpoint(ep netip.AddrPort, forRxPingTxID stun.TxID) (duplicatePing bool) {
	de.mu.Lock()
	defer de.mu.Unlock()

	if st, ok := de.endpointState[ep]; ok {
		duplicatePing = forRxPingTxID == st.lastGotPingTxID
		if !duplicatePing {
			st.lastGotPingTxID = forRxPingTxID
			// A ping from a peer with no trusted direct path, or a silent one,
			// shows that it is reachable again, and that a router which dropped
			// our earlier pings to this address may let one in now.
			if now := mono.Now(); de.canDirectPathProbeLocked() &&
				(!de.directTrustedLocked(now) ||
					de.directPathSilentLocked(now, now, de.directPathSuspectAfterLocked(now))) {
				// Ping back without waiting for the next probe. Only an
				// earlier ping back spaces this one out. The spacing bounds
				// what two ends whose pongs are lost make each other send: one
				// ping back per address per directPathIdleInterval, starting
				// over once a rebind or a failed send clears the address's
				// state, or the address is removed and learned again.
				if now.Sub(st.lastPingBack) >= directPathIdleInterval {
					st.lastPingBack = now
					de.startDiscoPingLocked(epAddr{ap: ep}, now, pingDiscovery, 0, nil)
				}
				de.wakeDirectPathProbeLocked(now)
			}
		}
		if st.lastGotPing.IsZero() {
			// Already-known endpoint from the network map.
			return duplicatePing
		}
		st.lastGotPing = time.Now()
		return duplicatePing
	}

	// Newly discovered endpoint. Exciting!
	de.c.dlogf("[v1] magicsock: disco: adding %v as candidate endpoint for %v (%s)", ep, de.discoShort(), de.publicKey.ShortString())
	de.endpointState[ep] = &endpointState{
		lastGotPing:     time.Now(),
		lastGotPingTxID: forRxPingTxID,
	}
	if de.canDirectPathProbeLocked() {
		now := mono.Now()
		de.endpointState[ep].lastPingBack = now // the ping to ep below is one
		de.pingCandidatesLocked(now, slices.Values([]netip.AddrPort{ep, de.bestAddr.ap}))
		de.wakeDirectPathProbeLocked(now)
	}

	// If for some reason this gets very large, do some cleanup.
	if size := len(de.endpointState); size > 100 {
		for ep, st := range de.endpointState {
			if st.shouldDeleteLocked() {
				de.deleteEndpointLocked("addCandidateEndpoint", ep)
			}
		}
		size2 := len(de.endpointState)
		de.c.dlogf("[v1] magicsock: disco: addCandidateEndpoint pruned %v (%s) candidate set from %v to %v entries", de.discoShort(), de.publicKey.ShortString(), size, size2)
	}
	de.publishDirectPathLocked(causeMutation, false)
	return false
}

// clearBestAddrLocked clears the bestAddr and related fields such that future
// packets will re-evaluate the best address to send to next.
//
// de.mu must be held.
func (de *endpoint) clearBestAddrLocked() {
	// Before setBestAddrLocked: stopLivenessLocked folds an elapsed silence
	// window into freshAfter only while bestAddr still names its address.
	de.stopLivenessLocked()
	de.setBestAddrLocked(addrQuality{})
	de.bestAddrAt = 0
	de.bestAddrSince = 0
	de.lastProofAt = 0
	de.trustBestAddrUntil = 0
}

// noteBadEndpoint marks udpAddr as a bad endpoint that would need to be
// re-evaluated before future use, this should be called for example if a send
// to udpAddr fails due to a host unreachable error or similar.
func (de *endpoint) noteBadEndpoint(udpAddr epAddr) {
	de.mu.Lock()
	defer de.mu.Unlock()

	de.clearBestAddrLocked()

	if !udpAddr.vni.IsSet() {
		if st, ok := de.endpointState[udpAddr.ap]; ok {
			st.clear()
		}
	}
	de.publishDirectPathLocked(causeMutation, false)
}

// noteConnectivityChange is called when connectivity changes enough
// that we should question our earlier assumptions about which paths
// work.
func (de *endpoint) noteConnectivityChange() {
	de.mu.Lock()
	defer de.mu.Unlock()

	if !de.c.directPathRecovery {
		de.clearBestAddrLocked()
	}

	for k := range de.endpointState {
		de.endpointState[k].clear()
	}
	if de.c.directPathRecovery {
		// A rebind opens a new freshness boundary: a pong to a ping from before
		// the rebind came over the old sockets and must not renew the path,
		// however late the old socket's reader delivers it. The window ends
		// before the one clock reading that also starts the episode, so an
		// elapsing window cannot move freshAfter past the probes' send time.
		de.stopLivenessLocked()
		now := mono.Now()
		de.freshAfter = now
		de.c.logf("magicsock: disco: node %v revalidate (rebind)", de.publicKey.ShortString())
		de.revalidateLocked(now, maps.Keys(de.endpointState))
		de.wakeDirectPathProbeLocked(now)
	}
	de.publishDirectPathLocked(causeMutation, false)
}

// pingSizeToPktLen calculates the minimum path MTU that would permit
// a disco ping message of length size to reach its target at
// udpAddr. size is the length of the entire disco message including
// disco headers. If size is zero, assume it is the safe wire MTU.
func pingSizeToPktLen(size int, udpAddr epAddr) tstun.WireMTU {
	if size == 0 {
		return tstun.SafeWireMTU()
	}
	headerLen := ipv4.HeaderLen
	if udpAddr.ap.Addr().Is6() {
		headerLen = ipv6.HeaderLen
	}
	headerLen += 8 // UDP header length
	if udpAddr.vni.IsSet() {
		headerLen += packet.GeneveFixedHeaderLength
	}
	return tstun.WireMTU(size + headerLen)
}

// pktLenToPingSize calculates the ping payload size that would
// create a disco ping message whose on-the-wire length is exactly mtu
// bytes long. If mtu is zero or less than the minimum ping size, then
// no MTU probe is desired and return zero for an unpadded ping.
func pktLenToPingSize(mtu tstun.WireMTU, is6 bool) int {
	if mtu == 0 {
		return 0
	}
	headerLen := ipv4.HeaderLen
	if is6 {
		headerLen = ipv6.HeaderLen
	}
	headerLen += 8 // UDP header length
	if mtu < tstun.WireMTU(headerLen) {
		return 0
	}
	return int(mtu) - headerLen
}

// handlePongConnLocked handles a Pong message (a reply to an earlier ping).
// It should be called with the Conn.mu held.
//
// It reports whether m.TxID corresponds to a ping that this endpoint sent.
func (de *endpoint) handlePongConnLocked(m *disco.Pong, di *discoInfo, src epAddr) (knownTxID bool) {
	de.mu.Lock()
	defer de.mu.Unlock()

	isDerp := src.ap.Addr() == tailcfg.DerpMagicIPAddr

	sp, ok := de.sentPing[m.TxID]
	if !ok {
		// This is not a pong for a ping we sent.
		return false
	}

	// Under DirectPathRecovery a reply past pingTimeoutDuration is late, and one
	// to a ping that discoPingTimeout kept for it (refreshOnly) is late too. A
	// late reply is evidence only of a path that is still working: it must not
	// run a callback, switch the best address, or count as a reply to a ping that
	// is long gone, and from directPathLateReplyHorizon on it is not a reply at
	// all: the ping is dropped as timed out, with none of a pong's effects.
	now := mono.Now()
	late := sp.refreshOnly || (de.c.directPathRecovery && now.Sub(sp.at) >= pingTimeoutDuration)
	if late && now.Sub(sp.at) >= directPathLateReplyHorizon {
		de.removeSentDiscoPingLocked(m.TxID, sp, discoPingTimedOut)
		return false
	}
	de.removeSentDiscoPingLocked(m.TxID, sp, discoPongReceived)
	knownTxID = true // for naked returns below

	pktLen := int(pingSizeToPktLen(sp.size, src))
	if sp.size != 0 {
		m := getPeerMTUsProbedMetric(tstun.WireMTU(pktLen))
		m.Add(1)
		if metricMaxPeerMTUProbed.Value() < int64(pktLen) {
			metricMaxPeerMTUProbed.Set(int64(pktLen))
		}
	}

	de.c.reportExitNodePong(de.publicKey, now)
	latency := now.Sub(sp.at)

	if late {
		if de.refreshFromLatePongLocked(sp, m, di, src, now) {
			de.publishDirectPathLocked(causeDirectPong, false)
		}
		return knownTxID
	}

	if hasUDPTransport && !isDerp && !src.vni.IsSet() {
		// Note: we check vni.isSet() as relay [epAddr]'s are not stored in
		// endpointState, they are either de.bestAddr or not.
		st, ok := de.endpointState[sp.to.ap]
		if !ok {
			// This is no longer an endpoint we care about.
			return
		}

		de.c.peerMap.setNodeKeyForEpAddr(src, de.publicKey)

		st.addPongReplyLocked(pongReply{
			latency: latency,
			pongAt:  now,
			from:    src.ap,
			pongSrc: m.Src,
		})
	}

	if sp.purpose != pingHeartbeat && sp.purpose != pingHeartbeatForUDPLifetime {
		de.c.dlogf("[v1] magicsock: disco: %v<-%v (%v, %v)  got pong tx=%x latency=%v pktlen=%v pong.src=%v%v", de.c.discoAtomic.Short(), de.discoShort(), de.publicKey.ShortString(), src, m.TxID[:6], latency.Round(time.Millisecond), pktLen, m.Src, logger.ArgWriter(func(bw *bufio.Writer) {
			if sp.to != src {
				fmt.Fprintf(bw, " ping.to=%v", sp.to)
			}
		}))
	}

	// Currently only CLI ping uses this callback.
	if sp.resCB.reply() {
		if sp.purpose == pingCLI {
			de.c.populateCLIPingResponseLocked(sp.resCB.res, latency, sp.to)
		}
		go sp.resCB.cb(sp.resCB.res)
	}
	if de.c.directPathRecovery && sp.at.Before(de.effectiveFreshAfterLocked(now)) {
		return knownTxID
	}

	// Promote this pong response to our current best address if it's lower latency.
	// TODO(bradfitz): decide how latency vs. preference order affects decision
	if hasUDPTransport && !isDerp {
		wasTrusted := de.bestAddrTrustedLocked(now)
		thisPong := addrQuality{
			epAddr:  sp.to,
			latency: latency,
			wireMTU: pingSizeToPktLen(sp.size, sp.to),
		}
		bestUntrusted := now.After(de.trustBestAddrUntil)
		if de.c.directPathRecovery {
			bestUntrusted = !wasTrusted
		}
		prevBest := de.bestAddr.epAddr
		// Another direct address also takes over from a path that had gone
		// silent when this ping left and has not answered since. Until
		// DirectPathProgress has answered since the path went silent, this rule
		// waits and the best such reply is kept: acknowledged data may still
		// count. A reply that is betterAddr switches at once all the same.
		replacesSilent := thisPong.isDirect() && thisPong.epAddr != prevBest &&
			de.directPathSilentLocked(now, sp.at, sp.suspectAfter)
		if replacesSilent && !de.progressAnsweredLocked(sp.suspectAfter) {
			replacesSilent = false
			held := de.heldPong
			if !de.directPathSilentLocked(now, held.sentAt, held.suspectAfter) || betterAddr(thisPong, held.addr) {
				de.heldPong = heldPong{
					addr: thisPong, disco: di.discoKey, sentAt: sp.at, at: now, suspectAfter: sp.suspectAfter,
				}
			}
		}
		if betterAddr(thisPong, de.bestAddr) || bestUntrusted || replacesSilent {
			de.c.logf("magicsock: disco: node %v %v now using %v mtu=%v tx=%x", de.publicKey.ShortString(), de.discoShort(), sp.to, thisPong.wireMTU, m.TxID[:6])
			de.debugUpdates.Add(EndpointChange{
				When: time.Now(),
				What: "handlePongConnLocked-bestAddr-update",
				From: de.bestAddr,
				To:   thisPong,
			})
			de.setBestAddrLocked(thisPong)
		}
		if de.bestAddr.epAddr == thisPong.epAddr {
			de.debugUpdates.Add(EndpointChange{
				When: time.Now(),
				What: "handlePongConnLocked-bestAddr-latency",
				From: de.bestAddr,
				To:   thisPong,
			})
			de.bestAddr.latency = latency
			de.bestAddrAt = now
			de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
			// The path turned trusted, or the best address switched to a
			// different direct address while trusted (a better path): either
			// way the published address is one the caller has not recorded
			// (Changed). A latency-only refresh of the same address is
			// published too, unchanged. A pong that leaves the best address not
			// direct publishes a clear, and only if the last value published was
			// not one.
			cause := causeMutation
			changed := false
			if thisPong.isDirect() {
				cause = causeDirectPong
				de.pathDisco = di.discoKey
				if de.c.directPathRecovery {
					// An elapsed window that onSilenceExpiry has not yet ended is
					// folded into freshAfter before the new window replaces it, so
					// a reply to a ping sent before it ended cannot renew the path
					// later.
					de.consumeElapsedSilenceLocked(now)
					de.liveUntil = now.Add(directPathSilenceWindow)
					de.armSilenceTimerLocked(de.bestAddr.epAddr, now, de.liveUntil)
					// A path that was not trusted, or one that ends an idle
					// backoff, is probed at the trusted cadence from now on.
					if !wasTrusted || de.idleBackoff > 0 {
						de.rearmDirectPathProbeLocked(now)
					}
				}
				switched := de.bestAddr.epAddr != prevBest
				changed = switched || (!wasTrusted && de.bestAddrTrustedLocked(now))
			}
			de.publishDirectPathLocked(cause, changed)
		}
	}
	return
}

// refreshFromLatePongLocked handles a reply that arrived after
// pingTimeoutDuration, or to a ping kept by keepForLateReplyLocked, and before
// directPathLateReplyHorizon. It only renews the silence window of the direct best
// address the ping went to. Every other effect of a pong (a new best address, a
// candidate's history, the peer map, a callback) needs a reply the ping's own
// timeout has not already given up on, so none happens here.
//
// A late reply renews the path only if all of these hold, so it cannot revive a
// path, a key or a recovery episode that has moved on since the ping was sent:
// it came from the address it was sent to over a direct path; the ping was a
// heartbeat or CLI ping; that address is the trusted direct best address under
// the disco key that trusted it; the ping was sent after the current recovery
// episode began; and it was sent after bestAddr took this address, so an A to B
// to A switch cannot be renewed by a ping from A's earlier tenure.
//
// It reports whether it renewed the path; the caller then publishes it.
//
// de.mu must be held.
func (de *endpoint) refreshFromLatePongLocked(
	ping sentPing, pong *disco.Pong, di *discoInfo, src epAddr, now mono.Time,
) (refreshed bool) {
	if !hasUDPTransport || !src.isDirect() || src != ping.to ||
		(ping.purpose != pingCLI && ping.purpose != pingHeartbeat) ||
		!de.directTrustedLocked(now) || de.bestAddr.epAddr != ping.to ||
		de.pathDisco != di.discoKey ||
		ping.at.Before(de.effectiveFreshAfterLocked(now)) ||
		de.bestAddrSince.IsZero() || ping.at.Before(de.bestAddrSince) {
		return false
	}
	st, ok := de.endpointState[ping.to.ap]
	if !ok {
		return false
	}
	latency := now.Sub(ping.at)
	st.addPongReplyLocked(pongReply{latency: latency, pongAt: now, from: src.ap, pongSrc: pong.Src})
	de.bestAddr.latency = latency
	de.bestAddrAt = now
	de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
	de.liveUntil = now.Add(directPathSilenceWindow)
	de.armSilenceTimerLocked(de.bestAddr.epAddr, now, de.liveUntil)
	return true
}

// epAddr is a [netip.AddrPort] with an optional Geneve header (RFC8926)
// [packet.VirtualNetworkID].
type epAddr struct {
	ap  netip.AddrPort          // if ap == tailcfg.DerpMagicIPAddr then vni is never set
	vni packet.VirtualNetworkID // vni.IsSet() indicates if this [epAddr] involves a Geneve header
}

// isDirect returns true if e.ap is valid and not tailcfg.DerpMagicIPAddr,
// and a VNI is not set.
func (e epAddr) isDirect() bool {
	return e.ap.IsValid() && e.ap.Addr() != tailcfg.DerpMagicIPAddr && !e.vni.IsSet()
}

func (e epAddr) String() string {
	if !e.vni.IsSet() {
		return e.ap.String()
	}
	return fmt.Sprintf("%v:vni:%d", e.ap.String(), e.vni.Get())
}

// addrQuality is an [epAddr], an optional [key.DiscoPublic] if a relay server
// is associated, a round-trip latency measurement, and path mtu.
type addrQuality struct {
	epAddr
	relayServerDisco key.DiscoPublic // only relevant if epAddr.vni.isSet(), otherwise zero value
	latency          time.Duration
	wireMTU          tstun.WireMTU
}

func (a addrQuality) String() string {
	// TODO(jwhited): consider including relayServerDisco
	return fmt.Sprintf("%v@%v+%v", a.epAddr, a.latency, a.wireMTU)
}

// betterAddr reports whether a is a better addr to use than b.
func betterAddr(a, b addrQuality) bool {
	if a.epAddr == b.epAddr {
		if a.wireMTU > b.wireMTU {
			// TODO(val): Think harder about the case of lower
			// latency and smaller or unknown MTU, and higher
			// latency but larger MTU. Probably in most cases the
			// largest MTU will also be the lowest latency but we
			// can't depend on that.
			return true
		}
		return false
	}
	if !b.ap.IsValid() {
		return true
	}
	if !a.ap.IsValid() {
		return false
	}

	// Geneve-encapsulated paths (UDP relay servers) are lower preference in
	// relation to non.
	if !a.vni.IsSet() && b.vni.IsSet() {
		return true
	}
	if a.vni.IsSet() && !b.vni.IsSet() {
		return false
	}

	// Each address starts with a set of points (from 0 to 100) that
	// represents how much faster they are than the highest-latency
	// endpoint. For example, if a has latency 200ms and b has latency
	// 190ms, then a starts with 0 points and b starts with 5 points since
	// it's 5% faster.
	var aPoints, bPoints int
	if a.latency > b.latency && a.latency > 0 {
		bPoints = int(100 - ((b.latency * 100) / a.latency))
	} else if b.latency > 0 {
		aPoints = int(100 - ((a.latency * 100) / b.latency))
	}

	// Prefer private IPs over public IPs as long as the latencies are
	// roughly equivalent, since it's less likely that a user will have to
	// pay for the bandwidth in a cloud environment.
	//
	// Additionally, prefer any loopback address strongly over non-loopback
	// addresses, and prefer link-local unicast addresses over other types
	// of private IP addresses since it's definitionally more likely that
	// they'll be on the same network segment than a general private IP.
	if a.ap.Addr().IsLoopback() {
		aPoints += 50
	} else if a.ap.Addr().IsLinkLocalUnicast() {
		aPoints += 30
	} else if a.ap.Addr().IsPrivate() {
		aPoints += 20
	}
	if b.ap.Addr().IsLoopback() {
		bPoints += 50
	} else if b.ap.Addr().IsLinkLocalUnicast() {
		bPoints += 30
	} else if b.ap.Addr().IsPrivate() {
		bPoints += 20
	}

	// Prefer IPv6 for being a bit more robust, as long as
	// the latencies are roughly equivalent.
	if a.ap.Addr().Is6() {
		aPoints += 10
	}
	if b.ap.Addr().Is6() {
		bPoints += 10
	}

	// Don't change anything if the latency improvement is less than 1%; we
	// want a bit of "stickiness" (a.k.a. hysteresis) to avoid flapping if
	// there's two roughly-equivalent endpoints.
	//
	// Points are essentially the percentage improvement of latency vs. the
	// slower endpoint; absent any boosts from private IPs, IPv6, etc., a
	// will be a better address than b by a fraction of 1% or less if
	// aPoints <= 1 and bPoints == 0.
	if aPoints <= 1 && bPoints == 0 {
		return false
	}

	return aPoints > bPoints
}

// handleCallMeMaybe handles a CallMeMaybe discovery message via
// DERP. The contract for use of this message is that the peer has
// already sent to us via UDP, so their stateful firewall should be
// open. Now we can Ping back and make it through.
func (de *endpoint) handleCallMeMaybe(m *disco.CallMeMaybe) {
	if runtime.GOOS == "js" {
		// Nothing to do on js/wasm if we can't send UDP packets anyway.
		return
	}
	de.mu.Lock()
	defer de.mu.Unlock()
	defer de.publishDirectPathLocked(causeMutation, false)

	now := time.Now()
	for ep := range de.isCallMeMaybeEP {
		de.isCallMeMaybeEP[ep] = false // mark for deletion
	}
	var newEPs []netip.AddrPort
	for _, ep := range m.MyNumber {
		if ep.Addr().Is6() && ep.Addr().IsLinkLocalUnicast() {
			// We send these out, but ignore them for now.
			// TODO: teach the ping code to ping on all interfaces
			// for these.
			continue
		}
		mak.Set(&de.isCallMeMaybeEP, ep, true)
		if es, ok := de.endpointState[ep]; ok {
			es.callMeMaybeTime = now
		} else {
			de.endpointState[ep] = &endpointState{callMeMaybeTime: now}
			newEPs = append(newEPs, ep)
		}
	}
	if len(newEPs) > 0 {
		de.debugUpdates.Add(EndpointChange{
			When: time.Now(),
			What: "handleCallMeMaybe-new-endpoints",
			To:   newEPs,
		})

		de.c.dlogf("[v1] magicsock: disco: call-me-maybe from %v %v added new endpoints: %v",
			de.publicKey.ShortString(), de.discoShort(),
			logger.ArgWriter(func(w *bufio.Writer) {
				for i, ep := range newEPs {
					if i > 0 {
						w.WriteString(", ")
					}
					w.WriteString(ep.String())
				}
			}))
	}

	// Delete any prior CallMeMaybe endpoints that weren't included
	// in this message.
	for ep, want := range de.isCallMeMaybeEP {
		if !want {
			delete(de.isCallMeMaybeEP, ep)
			if st := de.endpointState[ep]; st != nil {
				st.callMeMaybeTime = time.Time{}
			}
			de.deleteEndpointLocked("handleCallMeMaybe", ep)
		}
	}

	// Zero out all the lastPing times to force sendPingsLocked to send new ones,
	// even if it's been less than 5 seconds ago.
	for _, st := range de.endpointState {
		st.lastPing = 0
	}
	monoNow := mono.Now()
	de.sendDiscoPingsLocked(monoNow, false)

	// This hook is required to trigger peer relay path discovery around
	// disco "tailscale ping" initiated by de. We may be configured with peer
	// relay servers that differ from de.
	//
	// The only other peer relay path discovery hook is in [endpoint.runHeartbeat],
	// which runs around outbound WireGuard packet flow (under
	// DirectPathRecovery, while the peer has no trusted direct path, with or
	// without data), or if you are the "tailscale ping" initiator. Disco
	// "tailscale ping" does not propagate into wireguard-go.
	//
	// We choose not to hook this around disco ping reception since peer relay
	// path discovery can also trigger disco ping transmission, which *could*
	// lead to an infinite loop of peer relay path discovery between two peers,
	// absent intended triggers.
	if de.wantUDPRelayPathDiscoveryLocked(monoNow) {
		de.discoverUDPRelayPathsLocked(monoNow)
	}
	de.wakeDirectPathProbeLocked(monoNow)
}

func (de *endpoint) populatePeerStatus(ps *ipnstate.PeerStatus) {
	de.mu.Lock()
	defer de.mu.Unlock()

	ps.Relay = de.c.derpRegionCodeOfIDLocked(tailcfg.DERPRegionID(de.derpAddr.Port()))

	if de.lastSendExt.IsZero() {
		return
	}

	now := mono.Now()
	ps.LastWrite = de.lastSendExt.WallTime()
	ps.Active = now.Sub(de.lastSendExt) < sessionActiveTimeout

	udpAddr, derpAddr, _ := de.addrForSendLocked(now, false)
	if udpAddr.ap.IsValid() && !derpAddr.IsValid() {
		if udpAddr.vni.IsSet() {
			ps.PeerRelay = udpAddr.String()
		} else {
			ps.CurAddr = udpAddr.String()
		}
	}
}

// stopAndReset stops timers associated with de and resets its state back to zero.
// It's called when a discovery endpoint is no longer present in the
// NetworkMap, or when magicsock is transitioning from running to
// stopped state (via SetPrivateKey(zero))
func (de *endpoint) stopAndReset() {
	atomic.AddInt64(&de.numStopAndResetAtomic, 1) // +checklocksignore: every access to this field is atomic
	de.mu.Lock()
	defer de.mu.Unlock()

	if closing := de.c.closing.Load(); !closing {
		if de.isWireguardOnly {
			de.c.logf("[v1] magicsock: doing cleanup for wireguard key %s", de.publicKey.ShortString())
		} else {
			de.c.logf("[v1] magicsock: doing cleanup for discovery key %s", de.discoShort())
		}
	}

	de.debugUpdates.Add(EndpointChange{
		When: time.Now(),
		What: "stopAndReset-resetLocked",
	})
	de.resetLocked()
	de.publishDirectPathLocked(causeMutation, false) // the removal's clear; the endpoint publishes nothing after it
	de.stopHeartbeatLocked()
}

// resetLocked clears all the endpoint's p2p state, reverting it to a
// DERP-only endpoint. It does not stop the endpoint's heartbeat
// timer, if one is running.
func (de *endpoint) resetLocked() {
	de.clearBestAddrLocked()
	de.invalidateDiscoPathLocked()
}

// invalidateDiscoPathLocked discards in-flight disco/relay state that was
// established against the peer's current disco identity, so that path
// discovery re-runs from scratch.
func (de *endpoint) invalidateDiscoPathLocked() {
	de.lastSendExt = 0
	de.lastFullPing = 0
	de.lastCallMeMaybe = 0
	de.lastUDPRelayPathDiscovery = 0
	for _, es := range de.endpointState {
		es.lastPing = 0
	}
	if !de.isWireguardOnly {
		for txid, sp := range de.sentPing {
			de.removeSentDiscoPingLocked(txid, sp, discoPingResultUnknown)
		}
	}
	de.probeUDPLifetime.resetCycleEndpointLocked()
	if buildfeatures.HasNATTraversal && de.c != nil {
		de.c.relayManager.stopWork(de)
	}
}

func (de *endpoint) numStopAndReset() int64 {
	return atomic.LoadInt64(&de.numStopAndResetAtomic) // +checklocksignore: every access to this field is atomic
}

// setDERPHome sets the provided regionID as home for de. Calls to setDERPHome
// must never run concurrent to [Conn.updateRelayServersSet], otherwise
// [candidatePeerRelay] DERP home changes may be missed from the perspective of
// [relayManager].
func (de *endpoint) setDERPHome(regionID uint16) {
	de.mu.Lock()
	defer de.mu.Unlock()
	de.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, uint16(regionID))
	if buildfeatures.HasNATTraversal && de.c.relayManager.hasPeerRelayServers.Load() {
		de.c.relayManager.handleDERPHomeChange(de.publicKey, regionID)
	}
}
