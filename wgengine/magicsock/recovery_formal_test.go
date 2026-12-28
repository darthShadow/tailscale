// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

var updatePathRecoveryTable = flag.Bool("update-path_recovery-table", false,
	"write testdata/path_recovery_table.tla from the code")

const recoveryTableFile = "testdata/path_recovery_table.tla"

// The peer's direct addresses in a row: the best one, another one the endpoint
// already pings, and one it has not heard of.
var (
	recoveryRowBest  = netip.MustParseAddrPort("192.0.2.1:1234")
	recoveryRowOther = netip.MustParseAddrPort("192.0.2.2:1234")
	recoveryRowNew   = netip.MustParseAddrPort("192.0.2.3:1234")
)

// recoveryRowLatency is the best address's latency, and the latency of a pong
// to a ping of the current episode, so no address is better than another.
const recoveryRowLatency = 10 * time.Millisecond

// recoveryRowWindow is what is left of a row's open silence window: less than a
// full one, so a row that renews the window shows it.
const recoveryRowWindow = time.Second

// The values of a row's inputs.
var (
	recoveryBools = []bool{false, true}
	// recoveryPaths are the states of the best address: none, its window
	// closed, its window past its end with the expiry not yet run, trusted,
	// and trusted but silent for long enough that another address may take
	// over.
	recoveryPaths = []string{"none", "closed", "due", "live", "silent"}
)

// recoveryRowState is the endpoint state a row starts from.
type recoveryRowState struct {
	probe  bool   // the peer may be probed
	path   string // one of recoveryPaths
	cmm    string // the last CallMeMaybe: never, recent or old
	backed bool   // the probe timer has backed off
	timer  bool   // a probe timer is armed
}

// set puts de in s: two candidates, no pings in flight and a fresh episode
// boundary that a ping sent from now on passes. de.mu must be held.
func (s recoveryRowState) set(de *endpoint, now mono.Time) {
	de.stopHeartbeatLocked()
	de.stopLivenessLocked()
	for tx, sp := range de.sentPing {
		de.removeSentDiscoPingLocked(tx, sp, discoPingResultUnknown)
	}
	de.endpointState = map[netip.AddrPort]*endpointState{recoveryRowBest: {}, recoveryRowOther: {}}
	de.isCallMeMaybeEP = nil
	de.heartbeatDisabled = !s.probe
	de.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
	de.bestAddr = addrQuality{}
	de.bestAddrAt, de.bestAddrSince, de.lastProofAt, de.trustBestAddrUntil = 0, 0, 0, 0
	de.lastSendData, de.lastUDPRelayPathDiscovery = 0, 0
	de.lastFullPing = now
	de.heldPong = heldPong{}
	de.pathDisco = recoveryTestDisco
	de.freshAfter = now.Add(-150 * time.Millisecond)
	de.idleBackoff = 0
	if s.backed {
		de.idleBackoff = 2 * time.Second
	}
	switch s.cmm {
	case "recent":
		de.lastCallMeMaybe = now.Add(-time.Second)
	case "old":
		de.lastCallMeMaybe = now.Add(-discoPingInterval - time.Second)
	default:
		de.lastCallMeMaybe = 0
	}
	if s.path != "none" {
		de.bestAddr = addrQuality{ap: recoveryRowBest, latency: recoveryRowLatency}
		de.bestAddrSince = now.Add(-10 * time.Second)
		de.bestAddrAt = now
		de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
	}
	switch s.path {
	case "closed":
		de.bestAddrAt = now.Add(-3 * time.Second)
		de.trustBestAddrUntil = now.Add(-500 * time.Millisecond)
	case "due":
		de.bestAddrAt = now.Add(-3 * time.Second)
		de.liveUntil = now.Add(-100 * time.Millisecond)
	case "live":
		de.liveUntil = now.Add(recoveryRowWindow)
	case "silent":
		de.bestAddrAt = now.Add(-2 * time.Second)
		de.liveUntil = now.Add(recoveryRowWindow)
	default: // "none" has no best address to age
	}
	if s.timer {
		de.armHeartbeatLocked(time.Hour)
	}
}

// recoveryProbeTimer is the probe timer as it was before a call.
type recoveryProbeTimer struct {
	timer *time.Timer
	gen   uint64
}

func recoveryProbeTimerOf(de *endpoint) recoveryProbeTimer {
	return recoveryProbeTimer{de.heartBeatTimer, de.heartbeatGen}
}

// changed says what a call did to the probe timer, and whether it made a
// callback that has already fired stale. It stops the old timer. de.mu must be
// held.
func (b recoveryProbeTimer) changed(de *endpoint) (string, bool) {
	bumped := de.heartbeatGen != b.gen
	switch after := de.heartBeatTimer; {
	case after == nil && b.timer == nil:
		return "none", bumped
	case after == b.timer:
		return "same", bumped
	case after == nil && b.timer.Stop():
		return "leaked", bumped // dropped while still running
	case after == nil:
		return "stopped", bumped
	case b.timer == nil:
		return "armed", bumped
	case b.timer.Stop():
		return "leaked", bumped // the old timer was still running
	default:
		return "replaced", bumped
	}
}

// recoveryPinged reports whether a ping to addr is in flight. de.mu must be
// held.
func recoveryPinged(de *endpoint, addr netip.AddrPort) bool {
	for _, sp := range de.sentPing {
		if sp.to.ap == addr {
			return true
		}
	}
	return false
}

// recoveryTable collects the row sets of the table module.
type recoveryTable struct{ b strings.Builder }

func recoveryTLA(v any) string {
	switch v := v.(type) {
	case bool:
		return strings.ToUpper(strconv.FormatBool(v))
	case string:
		return strconv.Quote(v)
	default:
		panic(fmt.Sprintf("no TLA+ form for %T", v))
	}
}

// rows writes the set name of rows, each an input tuple and an output record.
func (tb *recoveryTable) rows(name string, rows []string) {
	tb.b.WriteString(name)
	tb.b.WriteString(" == {\n  ")
	tb.b.WriteString(strings.Join(rows, ",\n  "))
	tb.b.WriteString("\n}\n\n")
}

// recoveryRow is one row. out holds field names and values in turn.
func recoveryRow(in []any, out ...any) string {
	ins := make([]string, len(in))
	for i, v := range in {
		ins[i] = recoveryTLA(v)
	}
	outs := make([]string, 0, len(out)/2)
	for i := 0; i < len(out); i += 2 {
		outs = append(outs, fmt.Sprintf("%s |-> %s", out[i], recoveryTLA(out[i+1])))
	}
	return fmt.Sprintf("<< <<%s>>, [%s] >>", strings.Join(ins, ", "), strings.Join(outs, ", "))
}

// recoveryTickRows runs a probe timer's callback, current or replaced since it fired.
func recoveryTickRows(de *endpoint) []string {
	rows := make([]string, 0, 48)
	for _, stale := range recoveryBools {
		for _, probe := range recoveryBools {
			for _, path := range recoveryPaths[:4] {
				for _, cmm := range []string{"never", "recent", "old"} {
					now := mono.Now()
					de.mu.Lock()
					recoveryRowState{probe: probe, path: path, cmm: cmm, timer: true}.set(de, now)
					before := recoveryProbeTimerOf(de)
					gen := de.heartbeatGen
					if stale {
						gen--
					}
					de.mu.Unlock()
					de.runHeartbeat(gen)
					de.mu.Lock()
					pingBest, pingOther := recoveryPinged(de, recoveryRowBest), recoveryPinged(de, recoveryRowOther)
					called := de.lastCallMeMaybe == now
					timer, bumped := before.changed(de)
					de.mu.Unlock()
					synctest.Wait()
					rows = append(rows, recoveryRow([]any{stale, probe, path, cmm},
						"pingBest", pingBest, "pingOther", pingOther, "cmm", called,
						"timer", timer, "bumped", bumped))
				}
			}
		}
	}
	return rows
}

// recoveryExpiryRows runs a silence window's callback, for the window that is open or
// for one that a later pong has replaced.
func recoveryExpiryRows(de *endpoint) []string {
	rows := make([]string, 0, 4)
	for _, stale := range recoveryBools {
		for _, probe := range recoveryBools {
			now := mono.Now()
			de.mu.Lock()
			recoveryRowState{probe: probe, path: "live", timer: probe}.set(de, now)
			if !stale {
				de.liveUntil = now
			}
			addr := de.bestAddr.epAddr
			before := recoveryProbeTimerOf(de)
			de.mu.Unlock()
			de.onSilenceExpiry(addr, now)
			de.mu.Lock()
			ended := de.liveUntil.IsZero() && !de.bestAddrTrustedLocked(now)
			pingBest, pingOther := recoveryPinged(de, recoveryRowBest), recoveryPinged(de, recoveryRowOther)
			timer, bumped := before.changed(de)
			de.mu.Unlock()
			synctest.Wait()
			rows = append(rows, recoveryRow([]any{stale, probe},
				"ended", ended, "pingBest", pingBest, "pingOther", pingOther,
				"timer", timer, "bumped", bumped))
		}
	}
	return rows
}

// recoveryPong delivers the pong of tx from addr, which has to match a ping in
// flight.
func recoveryPong(t *testing.T, de *endpoint, tx stun.TxID, addr netip.AddrPort) {
	t.Helper()
	de.c.mu.Lock()
	known := de.handlePongConnLocked(&disco.Pong{TxID: tx, Src: addr},
		&discoInfo{discoKey: recoveryTestDisco}, epAddr{ap: addr})
	de.c.mu.Unlock()
	if !known {
		t.Fatalf("pong from %v: no ping matched", addr)
	}
}

// recoveryPongRows delivers a pong: to a ping sent before or after the episode
// boundary, from the best address or the other one.
func recoveryPongRows(t *testing.T, de *endpoint) []string {
	t.Helper()
	rows := make([]string, 0, 80)
	for _, stale := range recoveryBools {
		for _, probe := range recoveryBools {
			for _, path := range recoveryPaths {
				for _, from := range []string{"best", "other"} {
					for _, backed := range recoveryBools {
						addr := recoveryRowBest
						if from == "other" {
							addr = recoveryRowOther
						}
						now := mono.Now()
						sentAt := now.Add(-recoveryRowLatency)
						if stale {
							sentAt = now.Add(-200 * time.Millisecond)
						}
						tx := stun.NewTxID()
						timer := time.NewTimer(time.Hour)
						timer.Stop()
						de.mu.Lock()
						recoveryRowState{probe: probe, path: path, backed: backed, timer: probe}.set(de, now)
						de.sentPing[tx] = sentPing{
							to: epAddr{ap: addr}, at: sentAt, timer: timer, purpose: pingHeartbeat,
							suspectAfter: de.directPathSuspectAfterLocked(sentAt),
						}
						prev := de.bestAddr.ap
						before := recoveryProbeTimerOf(de)
						de.mu.Unlock()
						recoveryPong(t, de, tx, addr)
						de.mu.Lock()
						trusted := de.bestAddrTrustedLocked(now)
						switched := de.bestAddr.ap == addr && prev != addr
						renewed := de.liveUntil == now.Add(directPathSilenceWindow)
						change, bumped := before.changed(de)
						de.mu.Unlock()
						synctest.Wait()
						rows = append(rows, recoveryRow([]any{stale, probe, path, from, backed},
							"trusted", trusted, "switched", switched, "renewed", renewed,
							"timer", change, "bumped", bumped))
					}
				}
			}
		}
	}
	return rows
}

// recoveryPingRows delivers a disco ping from the best address, the other one or a new
// one.
func recoveryPingRows(de *endpoint) []string {
	rows := make([]string, 0, 60)
	for _, from := range []string{"best", "other", "new"} {
		for _, probe := range recoveryBools {
			for _, path := range recoveryPaths {
				for _, backed := range recoveryBools {
					addr := recoveryRowBest
					switch from {
					case "other":
						addr = recoveryRowOther
					case "new":
						addr = recoveryRowNew
					default: // "best"
					}
					now := mono.Now()
					de.mu.Lock()
					recoveryRowState{probe: probe, path: path, backed: backed, timer: probe}.set(de, now)
					before := recoveryProbeTimerOf(de)
					de.mu.Unlock()
					de.addCandidateEndpoint(addr, stun.NewTxID())
					de.mu.Lock()
					pingFrom, pingBest := recoveryPinged(de, addr), recoveryPinged(de, recoveryRowBest)
					_, learned := de.endpointState[addr]
					change, bumped := before.changed(de)
					de.mu.Unlock()
					synctest.Wait()
					rows = append(rows, recoveryRow([]any{from, probe, path, backed},
						"learned", learned, "pingFrom", pingFrom, "pingBest", pingBest,
						"timer", change, "bumped", bumped))
				}
			}
		}
	}
	return rows
}

// recoveryCallRows delivers a CallMeMaybe that lists an address the endpoint pings
// already, or one it has not heard of.
func recoveryCallRows(de *endpoint) []string {
	rows := make([]string, 0, 32)
	for _, listed := range []string{"known", "new"} {
		for _, probe := range recoveryBools {
			for _, path := range recoveryPaths[:4] {
				for _, backed := range recoveryBools {
					addr := recoveryRowOther
					if listed == "new" {
						addr = recoveryRowNew
					}
					now := mono.Now()
					de.mu.Lock()
					recoveryRowState{probe: probe, path: path, backed: backed, timer: probe}.set(de, now)
					before := recoveryProbeTimerOf(de)
					de.mu.Unlock()
					de.handleCallMeMaybe(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{addr}})
					de.mu.Lock()
					pingListed, pingBest := recoveryPinged(de, addr), recoveryPinged(de, recoveryRowBest)
					pingOther := recoveryPinged(de, recoveryRowOther)
					change, bumped := before.changed(de)
					de.mu.Unlock()
					synctest.Wait()
					rows = append(rows, recoveryRow([]any{listed, probe, path, backed},
						"pingListed", pingListed, "pingBest", pingBest, "pingOther", pingOther,
						"timer", change, "bumped", bumped))
				}
			}
		}
	}
	return rows
}

// recoveryEligibilityRows stops or resumes probing the peer.
func recoveryEligibilityRows(de *endpoint) []string {
	rows := make([]string, 0, 8)
	for _, disable := range recoveryBools {
		for _, armed := range recoveryBools {
			for _, path := range []string{"none", "live"} {
				now := mono.Now()
				de.mu.Lock()
				recoveryRowState{probe: disable, path: path, timer: armed}.set(de, now)
				before := recoveryProbeTimerOf(de)
				de.mu.Unlock()
				de.setHeartbeatDisabled(disable)
				de.mu.Lock()
				change, bumped := before.changed(de)
				de.mu.Unlock()
				synctest.Wait()
				rows = append(rows, recoveryRow([]any{disable, armed, path},
					"timer", change, "bumped", bumped))
			}
		}
	}
	return rows
}

// recoveryDiscoRows changes the peer's disco key, as a restart of the peer does.
func recoveryDiscoRows(de *endpoint) []string {
	rows := make([]string, 0, 4)
	for _, path := range recoveryPaths[:4] {
		now := mono.Now()
		tx := stun.NewTxID()
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		de.mu.Lock()
		recoveryRowState{probe: true, path: path, cmm: "recent", timer: true}.set(de, now)
		de.sentPing[tx] = sentPing{to: epAddr{ap: recoveryRowBest}, at: now, timer: timer, purpose: pingHeartbeat}
		de.changedActiveDiscoLocked()
		closed := de.liveUntil.IsZero() && !de.bestAddrTrustedLocked(now)
		rows = append(rows, recoveryRow([]any{path},
			"closed", closed, "freshNow", !de.effectiveFreshAfterLocked(now).Before(now),
			"cmmReset", de.lastCallMeMaybe.IsZero(), "dropped", len(de.sentPing) == 0))
		de.mu.Unlock()
		synctest.Wait()
	}
	return rows
}

// recoveryTableModule runs every row on de and returns the table module.
func recoveryTableModule(t *testing.T, de *endpoint) []byte {
	t.Helper()
	tb := &recoveryTable{}
	tb.b.WriteString("---- MODULE path_recovery_table ----\n" +
		"\\* Generated by TestPathRecoveryTable; do not edit.\n\n")
	tb.rows("TickRows", recoveryTickRows(de))
	tb.rows("ExpiryRows", recoveryExpiryRows(de))
	tb.rows("PongRows", recoveryPongRows(t, de))
	tb.rows("PingRows", recoveryPingRows(de))
	tb.rows("CallRows", recoveryCallRows(de))
	tb.rows("EligibilityRows", recoveryEligibilityRows(de))
	tb.rows("DiscoRows", recoveryDiscoRows(de))
	tb.b.WriteString("====\n")

	de.mu.Lock()
	recoveryRowState{probe: true, path: "none"}.set(de, mono.Now())
	de.mu.Unlock()
	return []byte(tb.b.String())
}

// TestPathRecoveryTable runs each step of an endpoint's probe and silence
// timers, and each message it receives, from every state the path recovery
// model can ask about, and compares what the code did with the table the model
// reads.
func TestPathRecoveryTable(t *testing.T) {
	recoveryTestTimeouts(t)
	var got []byte
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		_, de := recoveryTestEndpointFunc(t, true, func(key.NodePublic, DirectPath) {})
		got = recoveryTableModule(t, de)
	})

	if *updatePathRecoveryTable {
		if err := os.MkdirAll(filepath.Dir(recoveryTableFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recoveryTableFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(recoveryTableFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, want) {
		return
	}
	code, committed := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for i := range max(len(code), len(committed)) {
		var c, w string
		if i < len(code) {
			c = code[i]
		}
		if i < len(committed) {
			w = committed[i]
		}
		if c != w {
			t.Fatalf("table differs at line %d\ncode:      %s\ncommitted: %s", i+1, c, w)
		}
	}
}
