// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netcheck

// The explorer drives the real probe, reply and report code through every order
// of probes, replies and report ends until no new state appears, and checks
// each report against a reference that knows only which replies arrived, never
// their order. It is bounded by two reports, of three probes and then two, and
// by DERP nodes on two destination addresses in two regions. It does not run
// GetReport, so the probe plan, the goroutines, the timers and the HTTPS
// fallback stay outside it.

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
)

// The bounds: reports, and the probes handed to SendPacket in the first and in
// the second. Three let a retransmit and a second destination meet. The second
// report only has to form a verdict beside what the first one left behind.
const (
	exploreReports      = 2
	exploreFirstProbes  = 3
	exploreSecondProbes = 2
	exploreLimit        = 100_000
)

// exploreDERPMap has two nodes with one destination address, on two ports and
// in two regions, and two addresses within one region.
func exploreDERPMap() *tailcfg.DERPMap {
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, Nodes: []*tailcfg.DERPNode{
			{Name: "1a", RegionID: 1, IPv4: "198.51.100.1", IPv6: "2001:db8::1"},
			{Name: "1b", RegionID: 1, IPv4: "198.51.100.2"},
		}},
		2: {RegionID: 2, Nodes: []*tailcfg.DERPNode{
			{Name: "2a", RegionID: 2, IPv4: "198.51.100.1", STUNPort: 3479},
		}},
	}}
}

// exploreTargets are the probes the outside world can start.
var exploreTargets = []probe{
	{node: "1a", proto: probeIPv4},
	{node: "1b", proto: probeIPv4},
	{node: "2a", proto: probeIPv4},
	{node: "1a", proto: probeIPv6},
}

// exploreMappings are the addresses a STUN server can report for a target.
func exploreMappings(target int) []netip.AddrPort {
	if exploreTargets[target].proto == probeIPv6 {
		return []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::99]:1234")}
	}
	return []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:1234"),
		netip.MustParseAddrPort("192.0.2.1:5678"),
	}
}

// exploreSend is what SendPacket does with the probe it is handed.
type exploreSend uint8

const (
	sendSucceeds exploreSend = iota
	sendFails
	sendFailsAfterReply // the reply is in before SendPacket returns an error
)

// exploreTx is a probe that SendPacket was handed.
type exploreTx struct {
	id     stun.TxID
	target int
	dst    netip.AddrPort
}

// exploreRef is what one report has been told, without the order it was told in.
type exploreRef struct {
	attempted4, sent4, sent6 bool
	replies6                 int
	mappings4                map[netip.AddrPort]int  // replies for each reported address
	dests4                   map[netip.Addr]struct{} // destinations that replied
}

func newExploreRef() exploreRef {
	return exploreRef{mappings4: map[netip.AddrPort]int{}, dests4: map[netip.Addr]struct{}{}}
}

func (r *exploreRef) mapping() opt.Bool {
	switch {
	case len(r.mappings4) > 1:
		return opt.NewBool(true)
	case len(r.dests4) > 1:
		return opt.NewBool(false)
	default:
		return ""
	}
}

// exploreVerdicts is what a report concludes from its probes and replies.
type exploreVerdicts struct {
	mapping                        opt.Bool
	attempted4, canSend4, canSend6 bool
	udp, ipv4, ipv6                bool
	counters4                      string
}

// check returns how report differs from what r says it should conclude, or "".
func (r *exploreRef) check(report *Report) string {
	replied4 := len(r.mappings4) > 0
	want := exploreVerdicts{
		mapping:    r.mapping(),
		attempted4: r.attempted4,
		canSend4:   r.sent4 || replied4,
		canSend6:   r.sent6 || r.replies6 > 0,
		udp:        replied4 || r.replies6 > 0,
		ipv4:       replied4,
		ipv6:       r.replies6 > 0,
		counters4:  fmt.Sprint(r.mappings4),
	}
	got := exploreVerdicts{
		mapping:    report.MappingVariesByDestIP,
		attempted4: report.IPv4SendAttempted,
		canSend4:   report.IPv4CanSend,
		canSend6:   report.IPv6CanSend,
		udp:        report.UDP,
		ipv4:       report.IPv4,
		ipv6:       report.IPv6,
		counters4:  fmt.Sprint(report.GlobalV4Counters),
	}
	switch {
	case got.mapping != want.mapping:
		return fmt.Sprintf("MappingVariesByDestIP = %q, want %q", got.mapping, want.mapping)
	case got != want:
		return fmt.Sprintf("report says %+v, want %+v", got, want)
	default:
		return ""
	}
}

// exploreWorld is one history: a Client, the report it is building and what the
// network around it still holds.
type exploreWorld struct {
	c   *Client
	dm  *tailcfg.DERPMap
	now time.Time
	rs  *reportState // nil once the last report is stored

	target int         // the probe being started
	how    exploreSend // what SendPacket does with it

	probes int         // probes handed to SendPacket in this report
	out    []exploreTx // unanswered probes of this report
	stale  *exploreTx  // an unanswered probe of a stored report
	dup    *exploreTx  // the last probe that was answered
	ref    exploreRef

	stored    []*Report
	snapshots []string // each stored report as it was stored
}

func newExploreWorld(dm *tailcfg.DERPMap) *exploreWorld {
	w := &exploreWorld{dm: dm, now: time.Unix(1_000_000, 0)}
	w.c = &Client{
		Logf:       logger.Discard,
		TimeNow:    func() time.Time { return w.now },
		SendPacket: w.send,
	}
	w.begin()
	return w
}

// begin makes the state GetReport makes for a new report.
func (w *exploreWorld) begin() {
	w.ref = newExploreRef()
	w.probes = 0
	w.rs = &reportState{
		c:           w.c,
		start:       w.now,
		report:      newReport(),
		inFlight:    map[stun.TxID]func(netip.AddrPort){},
		stopProbeCh: make(chan struct{}, 1),
	}
	w.c.curState = w.rs
}

func (w *exploreWorld) send(pkt []byte, dst netip.AddrPort) (int, error) {
	id, err := stun.ParseBindingRequest(pkt)
	if err != nil {
		return 0, fmt.Errorf("parse the probe: %w", err)
	}
	w.probes++
	w.out = append(w.out, exploreTx{id: id, target: w.target, dst: dst})
	v4 := dst.Addr().Is4()
	w.ref.attempted4 = w.ref.attempted4 || v4
	switch w.how {
	case sendSucceeds:
		w.ref.sent4 = w.ref.sent4 || v4
		w.ref.sent6 = w.ref.sent6 || !v4
		return len(pkt), nil
	case sendFailsAfterReply:
		w.accept(len(w.out)-1, exploreMappings(w.target)[0])
		return 0, syscall.ENETUNREACH
	default:
		return 0, syscall.ENETUNREACH
	}
}

func (w *exploreWorld) deliver(tx exploreTx, mapped netip.AddrPort) {
	w.c.ReceiveSTUNPacket(stun.Response(tx.id, mapped), tx.dst)
}

// accept delivers the first reply to unanswered probe i of the current report.
func (w *exploreWorld) accept(i int, mapped netip.AddrPort) {
	tx := w.out[i]
	w.out = slices.Delete(w.out, i, i+1)
	w.dup = &tx
	if tx.dst.Addr().Is4() {
		w.ref.mappings4[mapped]++
		w.ref.dests4[tx.dst.Addr()] = struct{}{}
	} else {
		w.ref.replies6++
	}
	w.deliver(tx, mapped)
}

// exploreEvent is one step of the outside world. do reports whether the step can
// happen now, and what it broke.
type exploreEvent struct {
	name string
	do   func(ctx context.Context, world *exploreWorld) (happened bool, broke string)
}

func exploreProbeEvent(target int, how exploreSend, name string) exploreEvent {
	return exploreEvent{
		name: fmt.Sprintf("probe %s %v (%s)", exploreTargets[target].node, exploreTargets[target].proto, name),
		do: func(ctx context.Context, world *exploreWorld) (bool, string) {
			budget := exploreFirstProbes
			if len(world.stored) > 0 {
				budget = exploreSecondProbes
			}
			if world.rs == nil || world.probes == budget {
				return false, ""
			}
			world.target, world.how = target, how
			before, unset := world.probes, world.ref.mapping() == ""
			world.rs.runProbe(ctx, world.dm, exploreTargets[target], func() {})
			if unset && world.probes == before && exploreTargets[target].proto == probeIPv4 {
				return true, "an IPv4 probe was skipped while the mapping verdict is unset"
			}
			return true, ""
		},
	}
}

func exploreReplyEvent(target int, mapped netip.AddrPort) exploreEvent {
	return exploreEvent{
		name: fmt.Sprintf("reply to %s with %v", exploreTargets[target].node, mapped),
		do: func(_ context.Context, world *exploreWorld) (bool, string) {
			i := slices.IndexFunc(world.out, func(tx exploreTx) bool { return tx.target == target })
			if i < 0 {
				return false, ""
			}
			world.accept(i, mapped)
			return true, ""
		},
	}
}

// exploreEnd stores the report as GetReport does, and starts the next one.
func exploreEnd(_ context.Context, world *exploreWorld) (bool, string) {
	if world.rs == nil {
		return false, ""
	}
	report := world.c.finishAndStoreReport(world.rs, world.dm)
	world.c.curState = nil
	broke := world.ref.check(report)
	world.stored = append(world.stored, report)
	world.snapshots = append(world.snapshots, exploreReport(report))
	if len(world.out) > 0 {
		world.stale = &world.out[0]
	}
	world.out, world.dup, world.rs = nil, nil, nil
	world.now = world.now.Add(time.Second)
	if len(world.stored) < exploreReports {
		world.begin()
	}
	return true, broke
}

// exploreRepeat delivers a reply that no report is waiting for.
func exploreRepeat(name string, of func(world *exploreWorld) *exploreTx) exploreEvent {
	return exploreEvent{
		name: name,
		do: func(_ context.Context, world *exploreWorld) (bool, string) {
			tx := of(world)
			if tx == nil {
				return false, ""
			}
			mappings := exploreMappings(tx.target)
			world.deliver(*tx, mappings[len(mappings)-1])
			return true, ""
		},
	}
}

func exploreEvents() []exploreEvent {
	events := []exploreEvent{
		{name: "report ends", do: exploreEnd},
		exploreRepeat("late reply to a stored report's probe", func(w *exploreWorld) *exploreTx { return w.stale }),
		exploreRepeat("second reply to one probe", func(w *exploreWorld) *exploreTx { return w.dup }),
	}
	for target := range exploreTargets {
		events = append(events,
			exploreProbeEvent(target, sendSucceeds, "sent"),
			exploreProbeEvent(target, sendFails, "send fails"),
			exploreProbeEvent(target, sendFailsAfterReply, "replied to, then send fails"),
		)
		for _, mapped := range exploreMappings(target) {
			events = append(events, exploreReplyEvent(target, mapped))
		}
	}
	return events
}

// broken returns the promise the state breaks, or "".
func (w *exploreWorld) broken() string {
	if w.rs != nil {
		if msg := w.ref.check(w.rs.report); msg != "" {
			return msg
		}
	}
	if len(w.c.prev) != len(w.stored) {
		return fmt.Sprintf("%d reports in history, want %d", len(w.c.prev), len(w.stored))
	}
	for i, report := range w.stored {
		if exploreReport(report) != w.snapshots[i] {
			return "a stored report changed"
		}
	}
	if n := len(w.stored); n > 0 && w.c.last != w.stored[n-1] {
		return "the last report is not the one stored last"
	}
	return ""
}

// exploreReport encodes every field of a report. A region's latency is wall
// clock time, so only which regions have one is kept: two regions never reach
// the three that start the give-up timer, and latency otherwise only chooses
// the preferred region.
func exploreReport(report *Report) string {
	kept := *report
	for _, latency := range []*RegionLatency{&kept.RegionLatency, &kept.RegionV4Latency, &kept.RegionV6Latency} {
		regions := RegionLatency{}
		for id := range *latency {
			regions[id] = 0
		}
		*latency = regions
	}
	return fmt.Sprintf("%+v", kept)
}

// inFlight names the probes the report waits for. Transaction IDs are random,
// and probes of one target differ only in them and in when they were sent.
func (w *exploreWorld) inFlight() string {
	targets := make([]int, 0, len(w.rs.inFlight))
	for id := range w.rs.inFlight {
		targets = append(targets, w.targetOf(id))
	}
	slices.Sort(targets)
	return fmt.Sprint(targets)
}

// targetOf returns the target of the unanswered probe id, or -1.
func (w *exploreWorld) targetOf(id stun.TxID) int {
	for _, tx := range w.out {
		if tx.id == id {
			return tx.target
		}
	}
	return -1
}

func exploreExact(v any) string { return fmt.Sprint(v) }

// exploreReportFields classifies every field of reportState by how it enters a
// state's key. A nil encoder ignores the field.
func exploreReportFields() map[string]func(*exploreWorld) string {
	return map[string]func(*exploreWorld) string{
		// Ignored: the Client, whose own fields are classified apart, and locks.
		"reportState.c":           nil,
		"reportState.mu":          nil,
		"reportState.waitPortMap": nil,

		"reportState.start":       func(w *exploreWorld) string { return exploreExact(w.rs.start.Sub(w.now)) },
		"reportState.opts":        func(w *exploreWorld) string { return exploreExact(w.rs.opts) },
		"reportState.incremental": func(w *exploreWorld) string { return exploreExact(w.rs.incremental) },
		"reportState.stopProbeCh": func(w *exploreWorld) string { return exploreExact(len(w.rs.stopProbeCh)) },
		"reportState.report":      func(w *exploreWorld) string { return exploreReport(w.rs.report) },
		"reportState.inFlight":    (*exploreWorld).inFlight,
		"reportState.gotEP4":      func(w *exploreWorld) string { return exploreExact(w.rs.gotEP4) },
		"reportState.gotEP4Dst":   func(w *exploreWorld) string { return exploreExact(w.rs.gotEP4Dst) },
		"reportState.timers":      func(w *exploreWorld) string { return exploreExact(len(w.rs.timers)) },
	}
}

// exploreClientFields classifies every field of Client the same way.
func exploreClientFields() map[string]func(*exploreWorld) string {
	return map[string]func(*exploreWorld) string{
		// Ignored: the configuration, which is fixed, and the lock.
		"Client.NetMon":              nil,
		"Client.Verbose":             nil,
		"Client.Logf":                nil,
		"Client.TimeNow":             nil,
		"Client.SendPacket":          nil,
		"Client.SkipExternalNetwork": nil,
		"Client.PortMapper":          nil,
		"Client.UseDNSCache":         nil,
		"Client.mu":                  nil,

		"Client.ForcePreferredDERP": func(w *exploreWorld) string { return exploreExact(w.c.ForcePreferredDERP) },
		"Client.testEnoughRegions":  func(w *exploreWorld) string { return exploreExact(w.c.testEnoughRegions) },
		"Client.nextFull":           func(w *exploreWorld) string { return exploreExact(w.c.nextFull) },
		"Client.lastFull":           func(w *exploreWorld) string { return exploreExact(w.c.lastFull.IsZero()) },
		"Client.resolver":           func(w *exploreWorld) string { return exploreExact(w.c.resolver != nil) },

		// Canonical: building a report reads no stored one. Storing it reads
		// them for the preferred region alone, so their number is enough.
		"Client.prev": func(w *exploreWorld) string { return exploreExact(len(w.c.prev)) },
		"Client.last": func(w *exploreWorld) string { return exploreExact(w.c.last != nil) },
		"Client.curState": func(w *exploreWorld) string {
			if w.c.curState == nil {
				return "none"
			}
			return exploreExact(w.c.curState == w.rs)
		},
	}
}

// exploreAudit fails on a field that nobody has classified, and on a
// classification whose field is gone. It returns the fields that have encoders.
func exploreAudit(t *testing.T, fields map[string]func(*exploreWorld) string) []string {
	t.Helper()
	encoded := make([]string, 0, len(fields))
	seen := 0
	for _, typ := range []reflect.Type{reflect.TypeFor[reportState](), reflect.TypeFor[Client]()} {
		for field := range typ.Fields() {
			name := typ.Name() + "." + field.Name
			encode, ok := fields[name]
			if !ok {
				t.Fatalf("field audit: %s is not classified", name)
			}
			seen++
			if encode != nil {
				encoded = append(encoded, name)
			}
		}
	}
	if seen != len(fields) {
		t.Fatalf("field audit: %d fields classified, the structs have %d", len(fields), seen)
	}
	return encoded
}

type explorer struct {
	dm      *tailcfg.DERPMap
	events  []exploreEvent
	fields  map[string]func(*exploreWorld) string
	encoded []string

	paths  [][]int        // the first history that reached each state
	index  map[string]int // state key to state
	next   [][]int        // for each state and event, the next state, or -1
	others []exploreArrival

	first  map[string]string // each field's value where first seen
	varies map[string]bool   // fields seen with a second value
}

// exploreArrival is a further history that reached a known state.
type exploreArrival struct {
	state int
	path  []int
}

func (x *explorer) key(world *exploreWorld) string {
	parts := make([]string, 0, len(x.encoded)+1)
	for _, name := range x.encoded {
		if world.rs == nil && strings.HasPrefix(name, "reportState.") {
			continue
		}
		value := x.fields[name](world)
		if first, ok := x.first[name]; !ok {
			x.first[name] = value
		} else if first != value {
			x.varies[name] = true
		}
		parts = append(parts, name+"="+value)
	}
	out := make([]int, 0, len(world.out))
	for _, tx := range world.out {
		out = append(out, tx.target)
	}
	slices.Sort(out)
	// A late or second reply is ignored whichever probe it answers.
	parts = append(parts, fmt.Sprint(len(world.stored), world.probes, out, world.stale != nil, world.dup != nil))
	return strings.Join(parts, "\n")
}

func (x *explorer) history(path []int) string {
	names := make([]string, 0, len(path))
	for _, e := range path {
		names = append(names, x.events[e].name)
	}
	return strings.Join(names, "; ")
}

// run replays path on a fresh world and checks what its last event left. It
// reports false when that event cannot happen there.
func (x *explorer) run(t *testing.T, path []int) (*exploreWorld, bool) {
	t.Helper()
	world := newExploreWorld(x.dm)
	var happened bool
	var broke string
	for _, event := range path {
		happened, broke = x.events[event].do(t.Context(), world)
	}
	if !happened {
		return world, false
	}
	if broke == "" {
		broke = world.broken()
	}
	if broke != "" {
		t.Fatalf("%s\nafter: %s", broke, x.history(path))
	}
	return world, true
}

func (x *explorer) reach(t *testing.T) {
	t.Helper()
	x.paths = [][]int{nil}
	x.index = map[string]int{x.key(newExploreWorld(x.dm)): 0}
	for i := 0; i < len(x.paths); i++ {
		if len(x.paths) > exploreLimit {
			t.Fatalf("no fixpoint within %d states", exploreLimit)
		}
		row := make([]int, len(x.events))
		for event := range x.events {
			path := append(slices.Clip(x.paths[i]), event)
			world, happened := x.run(t, path)
			if !happened {
				row[event] = -1
				continue
			}
			key := x.key(world)
			state, known := x.index[key]
			if !known {
				state = len(x.paths)
				x.index[key] = state
				x.paths = append(x.paths, path)
			} else {
				x.others = append(x.others, exploreArrival{state, path})
			}
			row[event] = state
		}
		x.next = append(x.next, row)
	}
}

// merge extends every further history of a state by every event: two histories
// with one key must have the same futures, or the key drops something.
func (x *explorer) merge(t *testing.T) {
	t.Helper()
	for _, other := range x.others {
		for event := range x.events {
			world, happened := x.run(t, append(slices.Clip(other.path), event))
			want := x.next[other.state][event]
			got := -1
			if happened {
				state, known := x.index[x.key(world)]
				if !known {
					state = len(x.paths) // a state the first history never led to
				}
				got = state
			}
			if got != want {
				t.Fatalf("merge check: two histories with one key differ after %s\nfirst: %s\nother: %s",
					x.events[event].name, x.history(x.paths[other.state]), x.history(other.path))
			}
		}
	}
}

// TestExploreProbesRepliesAndReports: probe replies and reports in any order
// give the same verdicts. A report's mapping verdict is true once two replies
// differ, false once equal replies came from two destination addresses, and
// unset until then; it says an IPv4 probe was attempted exactly when SendPacket
// was handed one; and a stored report never changes.
func TestExploreProbesRepliesAndReports(t *testing.T) {
	t.Parallel()
	fields := exploreReportFields()
	maps.Copy(fields, exploreClientFields())
	graph := &explorer{
		dm:     exploreDERPMap(),
		events: exploreEvents(),
		fields: fields,
		first:  map[string]string{},
		varies: map[string]bool{},
	}
	graph.encoded = exploreAudit(t, fields)
	graph.reach(t)
	graph.merge(t)

	unchanged := make([]string, 0, len(graph.encoded))
	for _, name := range graph.encoded {
		if !graph.varies[name] {
			unchanged = append(unchanged, name)
		}
	}
	want := []string{
		"reportState.start", "reportState.opts", "reportState.incremental", "reportState.stopProbeCh",
		"reportState.timers", "Client.ForcePreferredDERP", "Client.testEnoughRegions", "Client.nextFull",
		"Client.lastFull", "Client.resolver",
	}
	slices.Sort(unchanged)
	slices.Sort(want)
	if !slices.Equal(unchanged, want) {
		t.Errorf("fields that no event changes: %v, want %v", unchanged, want)
	}
	t.Log("fixpoint: states=" + strconv.Itoa(len(graph.paths)) + " merge-checked=" + strconv.Itoa(len(graph.others)))
}
