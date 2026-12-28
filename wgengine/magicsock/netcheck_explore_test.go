// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

// The explorer drives a Conn through netchecks and through reports added for
// tests, in every order until no new state appears, and checks what the Conn
// keeps of them. Each netcheck is a whole GetReport of a netcheck.Client, with
// one DERP node and one of four fates for its IPv4 probe. Netchecks run one at
// a time, as endpoint updates do, so the explorer says nothing about a report
// added while one is under way.

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/health"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
)

const verdictLimit = 1000

// probeFate is what becomes of a netcheck's IPv4 STUN probe.
type probeFate uint8

const (
	stunOff         probeFate = iota // every node disables STUN, so none is sent
	sendRefused                      // the send fails
	probeUnanswered                  // the probe leaves and nothing comes back
	probeAnswered                    // the probe leaves and a reply arrives
)

// The netcheck log lines after which a report has nothing left to wait for:
// a probe was handed to SendPacket, or a node has no address to send one to.
// Should either change, the report waits out its own timeout instead.
const (
	probeSentLine = "sent to %v"
	noAddressLine = "netcheck.runProbe: named node %q has no %v address"
)

// verdictDERPMap has one node, kept off the HTTPS fallback by Avoid.
func verdictDERPMap(stunPort int) *tailcfg.DERPMap {
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Avoid: true, Nodes: []*tailcfg.DERPNode{{
			Name: "1a", RegionID: 1, HostName: "derp.invalid", IPv6: "none",
			STUNTestIP: "127.0.0.1", STUNPort: stunPort,
		}}},
	}}
}

// verdictWorld is one history: a Conn and what it should hold.
type verdictWorld struct {
	conn *Conn
	now  time.Time

	stored               *netcheck.Report // what GetLastNetcheckReport returns
	noV4, noV6, noV4Send bool
}

func newVerdictWorld(t *testing.T) (*verdictWorld, func()) {
	t.Helper()
	bus := eventbus.New()
	conn, err := NewConn(Options{
		EventBus:               bus,
		NetMon:                 netmon.NewStatic(),
		Logf:                   logger.Discard,
		HealthTracker:          health.NewTracker(bus),
		Metrics:                new(usermetric.Registry),
		DisablePortMapper:      true,
		TestOnlyPacketListener: idlePacketListener{},
	})
	if err != nil {
		bus.Close()
		t.Fatal(err)
	}
	world := &verdictWorld{conn: conn, now: time.Unix(1_000_000, 0)}
	return world, func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		bus.Close()
	}
}

// netcheck runs one netcheck whose probe meets fate, on a netcheck.Client of
// its own, so that nothing left over from an earlier one can end it.
func (w *verdictWorld) netcheck(ctx context.Context, fate probeFate) string {
	reportCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w.now = w.now.Add(time.Second)
	at := w.now

	checker := &netcheck.Client{
		NetMon:              w.conn.netMon,
		SkipExternalNetwork: true,
		Verbose:             true, // logs each send
		TimeNow:             func() time.Time { return at },
	}
	checker.Logf = func(format string, _ ...any) {
		if format == probeSentLine || format == noAddressLine {
			cancel()
		}
	}
	checker.SendPacket = func(pkt []byte, dst netip.AddrPort) (int, error) {
		switch fate {
		case probeUnanswered:
			return len(pkt), nil
		case probeAnswered:
			id, err := stun.ParseBindingRequest(pkt)
			if err != nil {
				return 0, fmt.Errorf("parse the probe: %w", err)
			}
			checker.ReceiveSTUNPacket(stun.Response(id, netip.MustParseAddrPort("192.0.2.1:1234")), dst)
			return len(pkt), nil
		default:
			return 0, syscall.ENETUNREACH
		}
	}
	stunPort := 0
	if fate == stunOff {
		stunPort = -1
	}
	w.conn.mu.Lock()
	w.conn.netChecker = checker
	w.conn.derpMap = verdictDERPMap(stunPort)
	w.conn.mu.Unlock()

	report, err := w.conn.updateNetInfo(reportCtx)
	if err != nil {
		return "updateNetInfo: " + err.Error()
	}
	sent, canSend := fate != stunOff, fate == probeUnanswered || fate == probeAnswered
	if report.IPv4SendAttempted != sent || report.IPv4CanSend != canSend || report.IPv4 != (fate == probeAnswered) {
		return fmt.Sprintf("the netcheck did not meet its probe's fate: %+v", report)
	}
	w.stored = report
	w.noV4, w.noV6 = fate != probeAnswered, true
	// Only a probe that was attempted and did not get out blocks sending.
	w.noV4Send = fate == sendRefused
	return ""
}

// add records a report as made at time at. It claims a failed send, which the
// Conn must not read from an added report.
func (w *verdictWorld) add(ctx context.Context, at time.Time) string {
	newer := w.stored == nil || at.After(w.stored.Now)
	w.conn.AddNetcheckReportForTest(verdictDERPMap(0), &netcheck.Report{IPv4SendAttempted: true}, at)
	if !newer {
		return ""
	}
	got := w.conn.GetLastNetcheckReport(ctx)
	if got == nil || !got.Now.Equal(at) {
		return "a newer report did not become the last netcheck report"
	}
	w.stored = got
	return ""
}

// verdictEvent is one step of the outside world. do reports whether the step can
// happen now, and what it broke.
type verdictEvent struct {
	name string
	do   func(ctx context.Context, world *verdictWorld) (happened bool, broke string)
}

func verdictNetcheck(name string, fate probeFate) verdictEvent {
	return verdictEvent{name, func(ctx context.Context, world *verdictWorld) (bool, string) {
		return true, world.netcheck(ctx, fate)
	}}
}

// verdictAddBeside adds a report dated relative to the stored one.
func verdictAddBeside(name string, offset time.Duration) verdictEvent {
	return verdictEvent{name, func(ctx context.Context, world *verdictWorld) (bool, string) {
		if world.stored == nil {
			return false, ""
		}
		return true, world.add(ctx, world.stored.Now.Add(offset))
	}}
}

func verdictEvents() []verdictEvent {
	return []verdictEvent{
		verdictNetcheck("netcheck with STUN disabled", stunOff),
		verdictNetcheck("netcheck whose send fails", sendRefused),
		verdictNetcheck("netcheck with no reply", probeUnanswered),
		verdictNetcheck("netcheck with a reply", probeAnswered),
		{"add a newer report", func(ctx context.Context, world *verdictWorld) (bool, string) {
			world.now = world.now.Add(time.Second)
			return true, world.add(ctx, world.now)
		}},
		verdictAddBeside("add an older report", -time.Second),
		verdictAddBeside("add a report of the same time", 0),
	}
}

// broken returns the promise the Conn breaks, or "".
func (w *verdictWorld) broken(ctx context.Context) string {
	got := w.conn.GetLastNetcheckReport(ctx)
	switch {
	case got != w.stored:
		return fmt.Sprintf("last netcheck report is not the newest: %s, want %s",
			verdictReport(got, w.now), verdictReport(w.stored, w.now))
	case w.conn.noV4Send.Load() != w.noV4Send:
		return fmt.Sprintf("noV4Send = %v, want %v", w.conn.noV4Send.Load(), w.noV4Send)
	case w.conn.noV4.Load() != w.noV4 || w.conn.noV6.Load() != w.noV6:
		return fmt.Sprintf("noV4, noV6 = %v, %v, want %v, %v",
			w.conn.noV4.Load(), w.conn.noV6.Load(), w.noV4, w.noV6)
	default:
		return ""
	}
}

// read is what the rest of the Conn and its callers get from netchecks.
func (w *verdictWorld) read() string {
	c := w.conn
	return fmt.Sprint(c.noV4.Load(), c.noV6.Load(), c.noV4Send.Load(),
		verdictReport(c.lastNetCheckReport.Load(), w.now))
}

// verdictReport encodes a report with its age for its time, and with which
// regions have a latency for their wall clock values.
func verdictReport(report *netcheck.Report, now time.Time) string {
	if report == nil {
		return "no report"
	}
	kept := *report
	age := now.Sub(kept.Now)
	kept.Now = time.Time{}
	for _, latency := range []*netcheck.RegionLatency{
		&kept.RegionLatency, &kept.RegionV4Latency, &kept.RegionV6Latency,
	} {
		regions := netcheck.RegionLatency{}
		for id := range *latency {
			regions[id] = 0
		}
		*latency = regions
	}
	return fmt.Sprintf("age %v %+v", age, kept)
}

// verdictNetInfo encodes the last NetInfo, with which latencies it has for
// their values.
func verdictNetInfo(w *verdictWorld) string {
	if w.conn.netInfoLast == nil {
		return "no NetInfo"
	}
	kept := w.conn.netInfoLast.Clone()
	for region := range kept.DERPLatency {
		kept.DERPLatency[region] = 0
	}
	return fmt.Sprintf("%+v", *kept)
}

// verdictFields classifies every field of Conn by how it enters a state's key.
// A nil encoder ignores the field.
func verdictFields(t *testing.T) map[string]func(*verdictWorld) string {
	t.Helper()
	fields := map[string]func(*verdictWorld) string{
		"noV4":     func(w *verdictWorld) string { return strconv.FormatBool(w.conn.noV4.Load()) },
		"noV6":     func(w *verdictWorld) string { return strconv.FormatBool(w.conn.noV6.Load()) },
		"noV4Send": func(w *verdictWorld) string { return strconv.FormatBool(w.conn.noV4Send.Load()) },
		"myDerp": func(w *verdictWorld) string {
			w.conn.mu.Lock()
			defer w.conn.mu.Unlock()
			return w.conn.myDerp.String()
		},
		"lastNetCheckReport": func(w *verdictWorld) string {
			return verdictReport(w.conn.lastNetCheckReport.Load(), w.now)
		},
		"netInfoLast": verdictNetInfo,
	}
	ignore := func(names string) {
		for name := range strings.FieldsSeq(names) {
			if _, ok := fields[name]; ok {
				t.Fatalf("field audit: %s is classified twice", name)
			}
			fields[name] = nil
		}
	}
	// Written by these events and read back by none of them: each netcheck
	// gets its own netChecker and DERP map, homeDERPGauge mirrors myDerp, and
	// the rest are locks.
	ignore("netChecker derpMap homeDERPGauge mu muCond")
	// Neither a netcheck nor an added report changes these.
	ignore(`
		relayedDataAllowed derpDataSuppressed relayedDataSent quicDontFragment signalingRegions
		maxCallMeMaybeEndpoints directPathRecovery directPathFunc directPathProgress eventBus eventClient
		logf epFunc derpActiveFunc idleFunc testOnlyPacketListener onDERPRecv netMon health extraRootCAs
		controlKnobs derpAppName connCtx connCtxCancel donec allocRelayEndpointPub portUpdatePub
		homeDERPChangedPub pconn4 pconn6 udpSockets closeDisco4 closeDisco6 portMapper derpRecvCh bind
		cloudInfo silentDiscoOn probeUDPLifetimeOn networkUp debugLogging havePrivateKey publicKeyAtomic
		derpMapAtomic port peerMTUEnabled connCounter captureHook discoAtomic usingCachedNetmap onlyTCP443
		localDenied gatesLocalNetwork closed closing derpCleanupTimer derpCleanupTimerArmed
		periodicReSTUNTimer endpointsUpdateActive wantEndpointsUpdate lastEndpoints lastEndpointsTime
		onEndpointRefreshed endpointTracker peerMap relayManager discoInfo netInfoFunc self peersByID filt
		relayClientEnabled lastFlags privateKey everHadKey homeless derpStarted activeDerp prevDerp
		derpRoute peerLastDerp wgPinger getPeerByKey lastErrRebind appliedDisableUDPGRO
		appliedDisableUDPGSO staticEndpoints metrics initializedAt checkNetworkUpDuringTests
	`)
	return fields
}

// verdictAudit fails on a field that nobody has classified, and on a
// classification whose field is gone. It returns the fields that have encoders.
func verdictAudit(t *testing.T, fields map[string]func(*verdictWorld) string) []string {
	t.Helper()
	encoded := make([]string, 0, len(fields))
	seen := 0
	for field := range reflect.TypeFor[Conn]().Fields() {
		encode, ok := fields[field.Name]
		if !ok {
			t.Fatalf("field audit: Conn.%s is not classified", field.Name)
		}
		seen++
		if encode != nil {
			encoded = append(encoded, field.Name)
		}
	}
	if seen != len(fields) {
		t.Fatalf("field audit: %d fields classified, Conn has %d", len(fields), seen)
	}
	return encoded
}

// verdictStep is where an event leads from a state: the next state, or -1 where
// it cannot happen, and what can be read there.
type verdictStep struct {
	state int
	read  string
}

// verdictArrival is a further history that reached a known state.
type verdictArrival struct {
	state int
	path  []int
}

type verdictExplorer struct {
	events  []verdictEvent
	fields  map[string]func(*verdictWorld) string
	encoded []string

	paths  [][]int        // the first history that reached each state
	index  map[string]int // state key to state
	next   [][]verdictStep
	others []verdictArrival

	first  map[string]string // each field's value where first seen
	varies map[string]bool   // fields seen with a second value
}

func (x *verdictExplorer) key(world *verdictWorld) string {
	parts := make([]string, 0, len(x.encoded))
	for _, name := range x.encoded {
		value := x.fields[name](world)
		if first, ok := x.first[name]; !ok {
			x.first[name] = value
		} else if first != value {
			x.varies[name] = true
		}
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, "\n")
}

func (x *verdictExplorer) history(path []int) string {
	names := make([]string, 0, len(path))
	for _, e := range path {
		names = append(names, x.events[e].name)
	}
	return strings.Join(names, "; ")
}

// run replays path on a fresh Conn and checks what its last event left. It
// returns the state reached, adding it when it is new.
func (x *verdictExplorer) run(t *testing.T, path []int) verdictStep {
	t.Helper()
	world, closeWorld := newVerdictWorld(t)
	defer closeWorld()
	happened := true // the empty history
	var broke string
	for _, event := range path {
		happened, broke = x.events[event].do(t.Context(), world)
	}
	if !happened {
		return verdictStep{state: -1}
	}
	if broke == "" {
		broke = world.broken(t.Context())
	}
	if broke != "" {
		t.Fatalf("%s\nafter: %s", broke, x.history(path))
	}
	key := x.key(world)
	state, known := x.index[key]
	if !known {
		state = len(x.paths)
		x.index[key] = state
		x.paths = append(x.paths, path)
	}
	return verdictStep{state, world.read()}
}

func (x *verdictExplorer) reach(t *testing.T) {
	t.Helper()
	x.run(t, nil)
	for i := 0; i < len(x.paths); i++ { //nolint:intrange // x.run appends to x.paths, which the loop must reach
		if len(x.paths) > verdictLimit {
			t.Fatalf("no fixpoint within %d states", verdictLimit)
		}
		row := make([]verdictStep, len(x.events))
		for event := range x.events {
			path := append(slices.Clip(x.paths[i]), event)
			states := len(x.paths)
			row[event] = x.run(t, path)
			if row[event].state >= 0 && row[event].state < states {
				x.others = append(x.others, verdictArrival{row[event].state, path})
			}
		}
		x.next = append(x.next, row)
	}
}

// merge extends every further history of a state by every event: two histories
// with one key must have the same futures, or the key drops something.
func (x *verdictExplorer) merge(t *testing.T) {
	t.Helper()
	for _, other := range x.others {
		for event := range x.events {
			if x.run(t, append(slices.Clip(other.path), event)) != x.next[other.state][event] {
				t.Fatalf("merge check: two histories with one key differ after %s\nfirst: %s\nother: %s",
					x.events[event].name, x.history(x.paths[other.state]), x.history(other.path))
			}
		}
	}
}

// TestExploreNetchecksAndAddedReports: the Conn holds that it cannot send IPv4
// exactly when its last netcheck attempted an IPv4 probe that did not get out,
// and a report added for a test replaces the stored one only when it is newer.
//
// It does not run in parallel: closing a Conn deregisters the metrics of every
// Conn in the process.
func TestExploreNetchecksAndAddedReports(t *testing.T) {
	fields := verdictFields(t)
	graph := &verdictExplorer{
		events:  verdictEvents(),
		fields:  fields,
		encoded: verdictAudit(t, fields),
		index:   map[string]int{},
		first:   map[string]string{},
		varies:  map[string]bool{},
	}
	graph.reach(t)
	graph.merge(t)

	// The fields no event changes are the ignored ones listed above; every
	// field in the key takes more than one value.
	for _, name := range graph.encoded {
		if !graph.varies[name] {
			t.Errorf("no event changes %s, which is in the state key", name)
		}
	}
	t.Logf("fixpoint: states=%d merge-checked=%d", len(graph.paths), len(graph.others))
}
