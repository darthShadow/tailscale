// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"regexp"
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
	"tailscale.com/types/logger"
)

var updateHeldPongTable = flag.Bool("update-path_publication-table", false,
	"write testdata/path_publication_heldpong_table.tla from the code")

const heldPongTableFile = "testdata/path_publication_heldpong_table.tla"

var (
	pathReplayA = netip.MustParseAddrPort("192.0.2.1:1234")
	pathReplayB = netip.MustParseAddrPort("192.0.2.2:1234")
)

func pathReplayBool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }

// heldPongTrustRows runs the trust test of a direct best address over every order of the end of its silence window,
// its trust bound and the time it is asked at.
func heldPongTrustRows(de *endpoint) []string {
	at := func(v int) mono.Time { return mono.Time(time.Duration(v) * time.Second) }
	rows := make([]string, 0, 64)
	for lu := range 4 {
		for trust := range 4 {
			for now := range 4 {
				de.mu.Lock()
				de.bestAddr = addrQuality{ap: pathReplayA}
				de.liveUntil, de.trustBestAddrUntil = at(lu), at(trust)
				trusted := de.bestAddrTrustedLocked(at(now))
				de.mu.Unlock()
				rows = append(rows, fmt.Sprintf("<<%d, %d, %d, %s>>", lu, trust, now, pathReplayBool(trusted)))
			}
		}
	}
	return rows
}

// heldPongState is one concrete endpoint state takeHeldPong starts from: the seven inputs of a row, and which of the
// states that stand for the same row this is.
type heldPongState struct {
	answered, cand, other, fresh, probed, trusted, gap bool

	noProgress bool // Options.DirectPathProgress is unset
	dataProof  bool // the path's last proof is acknowledged data rather than a pong
	unprobed   string
	untrusted  string
}

// run sets de to s, calls takeHeldPong and reports whether it kept the reply, dropped it or switched to it.
func (s heldPongState) run(t *testing.T, de *endpoint) string {
	t.Helper()
	const suspectAfter = 500 * time.Millisecond
	type path struct {
		best                 epAddr
		bestAt, live, trusts mono.Time
		disco                key.DiscoPublic
	}
	view := func() path {
		return path{de.bestAddr.epAddr, de.bestAddrAt, de.liveUntil, de.trustBestAddrUntil, de.pathDisco}
	}

	de.mu.Lock()
	now := mono.Now()
	proof := now.Add(-2 * time.Second)
	de.c.directPathProgress = nil
	if !s.noProgress {
		de.c.directPathProgress = func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
			return time.Time{}, time.Time{}, false
		}
	}
	de.stopHeartbeatLocked()
	de.stopLivenessLocked()
	de.heartbeatDisabled, de.removed, de.expired = false, false, false
	if !s.probed {
		switch s.unprobed {
		case "disabled":
			de.heartbeatDisabled = true
		case "removed":
			de.removed = true
		case "expired":
			de.expired = true
		default:
		}
	}
	held := heldPong{
		addr:  addrQuality{ap: pathReplayA},
		disco: key.NewDisco().Public(), sentAt: proof.Add(suspectAfter), at: now.Add(-time.Second),
		suspectAfter: suspectAfter,
	}
	if s.other {
		held.addr.ap = pathReplayB
	}
	if !s.gap {
		held.sentAt--
	}
	de.bestAddr = addrQuality{ap: pathReplayA}
	de.bestAddrAt, de.lastProofAt = proof, proof.Add(-time.Second)
	if s.dataProof {
		de.bestAddrAt, de.lastProofAt = de.lastProofAt, de.bestAddrAt
	}
	de.progressAskedAt = proof.Add(suspectAfter)
	if !s.answered {
		de.progressAskedAt--
	}
	de.freshAfter = held.sentAt
	if !s.fresh {
		de.freshAfter++
	}
	de.liveUntil, de.trustBestAddrUntil = now.Add(time.Second), now.Add(6*time.Second)
	if !s.trusted {
		if s.untrusted == "closed" {
			de.liveUntil = 0
		} else {
			de.trustBestAddrUntil = now
		}
	}
	de.pathDisco = recoveryTestDisco
	de.endpointState = map[netip.AddrPort]*endpointState{pathReplayA: {}, pathReplayB: {}}
	if !s.cand {
		delete(de.endpointState, held.addr.ap)
	}
	de.heldPong = held
	before := view()
	de.mu.Unlock()

	de.takeHeldPong()

	de.mu.Lock()
	defer de.mu.Unlock()
	after, kept := view(), de.heldPong
	de.stopHeartbeatLocked()
	de.stopLivenessLocked()
	switched := path{
		held.addr.epAddr, now, held.at.Add(directPathSilenceWindow), held.at.Add(trustUDPAddrDuration), held.disco,
	}
	switch {
	case after == before && kept == held:
		return "keep"
	case after == before && kept == (heldPong{}):
		return "drop"
	case after == switched && kept == (heldPong{}):
		return "switch"
	}
	t.Fatalf("%+v: takeHeldPong left %+v holding %+v, from %+v", s, after, kept, before)
	return ""
}

// heldPongTakeRows runs takeHeldPong for every combination of a row's inputs. All states of a row must give one
// outcome.
func heldPongTakeRows(t *testing.T, de *endpoint) []string {
	t.Helper()
	rows := make([]string, 0, 128)
	for bits := range 128 {
		bit := func(n int) bool { return bits&(64>>n) != 0 }
		s := heldPongState{
			answered: bit(0), cand: bit(1), other: bit(2), fresh: bit(3), probed: bit(4), trusted: bit(5), gap: bit(6),
		}
		in := []bool{s.answered, s.cand, s.other, s.fresh, s.probed, s.trusted, s.gap}
		noProgress, unprobed, untrusted := []bool{false}, []string{""}, []string{""}
		if s.answered {
			noProgress = []bool{false, true}
		}
		if !s.probed {
			unprobed = []string{"disabled", "removed", "expired"}
		}
		if !s.trusted {
			untrusted = []string{"bound", "closed"}
		}
		outcome := ""
		for _, s.noProgress = range noProgress {
			for _, s.dataProof = range []bool{false, true} {
				for _, s.unprobed = range unprobed {
					for _, s.untrusted = range untrusted {
						got := s.run(t, de)
						if outcome != "" && got != outcome {
							t.Fatalf("%+v: takeHeldPong gives %q, another state of its row %q", s, got, outcome)
						}
						outcome = got
					}
				}
			}
		}
		var row strings.Builder
		for _, v := range in {
			row.WriteString(pathReplayBool(v) + ", ")
		}
		rows = append(rows, fmt.Sprintf("<<%s%q>>", row.String(), outcome))
	}
	return rows
}

// TestHeldPongTable writes, as a TLA+ module, when a direct best address is trusted and what takeHeldPong does with a
// kept reply, and compares it with the module Shunpike's model of direct-path publication checks its own rules against.
func TestHeldPongTable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		c, de := recoveryTestEndpointOptions(t, Options{DirectPathRecovery: true}, idlePacketListener{})
		c.logf = logger.Discard
		got := fmt.Sprintf(`------------------ MODULE path_publication_heldpong_table ------------------
\* Written by wgengine/magicsock/heldpong_formal_test.go from the code:
\*   go test ./wgengine/magicsock -run '^TestHeldPongTable$' -update-path_publication-table
EXTENDS Naturals

\* <<end of the silence window (0: none open), trust bound, time, trusted>>
TrustRows == {
  %s
}

\* <<DirectPathProgress answered, address still a candidate, other than the best address, ping not older than
\*   freshAfter, peer probed, path trusted, ping left a suspect gap after the last proof, outcome>>
TakeRows == {
  %s
}
=============================================================================
`, strings.Join(heldPongTrustRows(de), ",\n  "), strings.Join(heldPongTakeRows(t, de), ",\n  "))
		if *updateHeldPongTable {
			if err := os.WriteFile(heldPongTableFile, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		want, err := os.ReadFile(heldPongTableFile)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			file, code := strings.Split(string(want), "\n"), strings.Split(got, "\n")
			n := 0
			for n < len(file)-1 && n < len(code)-1 && file[n] == code[n] {
				n++
			}
			t.Fatalf("%s line %d differs from the code, which gives %q for %q",
				heldPongTableFile, n+1, code[n], file[n])
		}
	})
}

// The bounds of EdgeEnum.cfg, which is the model's. A tick is half a silence window and a little: the window is two
// ticks, and the trust bound ends inside the sixth.
const (
	pathReplayTick      = directPathSilenceWindow/2 + time.Millisecond
	pathReplayMaxTick   = 2
	pathReplayMaxEvents = 2
	pathReplayMaxEpoch  = 1
	// The model's PubTicks and SuspectTicks: the silence window and the gap that makes a path silent.
	pathReplayPubTicks     = 2
	pathReplaySuspectTicks = 1
)

var (
	pathReplayBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	pathReplayEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	pathReplayDone  = regexp.MustCompile(
		`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`,
	)
)

// pathReplayGraph is the model's printed steps: for each state and event, the next state. States and events are the
// text TLC prints, without white space.
type pathReplayGraph map[string]map[string]string

// pathReplaySplit returns the elements of a TLA+ tuple written without white space.
func pathReplaySplit(tuple string) []string {
	inner := strings.TrimSuffix(strings.TrimPrefix(tuple, "<<"), ">>")
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(inner); i++ {
		switch {
		case strings.HasPrefix(inner[i:], "<<"):
			depth, i = depth+1, i+1
		case strings.HasPrefix(inner[i:], ">>"):
			depth, i = depth-1, i+1
		case inner[i] == '{':
			depth++
		case inner[i] == '}':
			depth--
		case inner[i] == ',' && depth == 0:
			out, from = append(out, inner[from:i]), i+1
		default:
		}
	}
	return append(out, inner[from:])
}

func pathReplayTuple(elements ...string) string { return "<<" + strings.Join(elements, ",") + ">>" }

// readPathReplayGraph reads TLC's printed edges. Every state TLC generates but the initial one is an edge, so a skipped
// one is counted.
func readPathReplayGraph(t *testing.T, path string) pathReplayGraph {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	g := pathReplayGraph{}
	chunks := pathReplayBegin.Split(text, -1)[1:]
	for _, chunk := range chunks {
		stop := pathReplayEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := pathReplaySplit(pathReplayTuple(strings.Join(strings.Fields(chunk[:stop[0]]), "")))
		if len(parts) != 3 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		from, event, to := parts[0], parts[1], parts[2]
		if g[from] == nil {
			g[from] = map[string]string{}
		}
		if _, ok := g[from][event]; ok {
			t.Fatalf("state %s has two edges for %s", from, event)
		}
		g[from][event] = to
	}
	total := pathReplayDone.FindStringSubmatch(text)
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-1 {
		t.Fatalf("printed edges read: %d, TLC generated %s states, one of them initial", len(chunks), total[1])
	}
	return g
}

// pathReplayCall is one event of the model, without its outcome.
type pathReplayCall struct {
	name           string
	i              int    // the endpoint instance, 1 or 2, or 0
	arg            string // a pong's address, or the disco key SetPeers brings
	sent, at, recv int    // rebind resets before a ping or packet left, the tick it left, the tick it was acknowledged
	better, kept   bool   // whether a pong's address is better than the best one, and than the kept reply's
	ok             bool   // whether the rebind's bind succeeds, or the kept reply's address is still a candidate
}

func (c pathReplayCall) event() string {
	name, i := strconv.Quote(c.name), strconv.Itoa(c.i)
	switch c.name {
	case "SetPeersStart":
		return pathReplayTuple(name, c.arg)
	case "RebindMagic":
		return pathReplayTuple(name, pathReplayBool(c.ok))
	case "Pong":
		return pathReplayTuple(name, i, c.arg, strconv.Itoa(c.sent), strconv.Itoa(c.at), pathReplayBool(c.better),
			pathReplayBool(c.kept))
	case "Take":
		return pathReplayTuple(name, i, pathReplayBool(c.ok))
	case "Progress":
		return pathReplayTuple(name, i, strconv.Itoa(c.sent), strconv.Itoa(c.at), strconv.Itoa(c.recv))
	}
	if c.i != 0 {
		return pathReplayTuple(name, i)
	}
	return pathReplayTuple(name)
}

// connLocked reports whether the code takes Conn.mu for c, so that it cannot run while a publication that holds it is
// on its way.
func (c pathReplayCall) connLocked() bool {
	switch c.name {
	case "Pong", "NewEndpoint", "SwapDisco", "RemovePeer":
		return true
	}
	return false
}

// pathReplayPublication is the model's name for the mutator that publishes during a call.
var pathReplayPublication = map[string]string{
	"Pong": "pong", "Progress": "quicProgress", "Take": "takeHeld", "Liveness": "liveness",
	"PingTimeout": "pingTimeout", "SendError": "sendError", "NewEndpoint": "newEndpoint",
	"CallMeMaybe": "callMeMaybe", "SwapDisco": "discoChange",
	"RemovePeer": "remove", "RebindMagic": "rebindReset",
}

// pathReplayer owns the one Conn that every replayed history runs on, one peer at a time.
type pathReplayer struct {
	t        *testing.T
	c        *Conn
	listener *failableListener
	discos   [2]key.DiscoPublic
	nodes    tailcfg.NodeID
	world    *pathReplayWorld
}

// pathReplayWorld is one history: a peer's endpoints in magicsock, and the model's variables that stand for the engine,
// the network and the clock.
type pathReplayWorld struct {
	r   *pathReplayer
	nid tailcfg.NodeID
	nk  key.NodePublic
	ep  [2]*endpoint

	now, epoch, ev, cur      int
	eDisco, setp, todo, reb  string
	queue                    [2]string
	base                     mono.Time
	last                     [pathReplayMaxTick + 1]mono.Time // the latest instant used in each tick
	resets                   []mono.Time                      // the instant of each rebind reset
	born, fe                 [2]int                           // the rebind count an instance was made at, and reset at
	forgot                   [2]mono.Time                     // when an instance last forgot its outstanding pings
	published                []DirectPath                     // by the call in progress
	progressSent, progressAt time.Time                        // the pair DirectPathProgress returns; zero for none
}

func newPathReplayer(t *testing.T) *pathReplayer {
	t.Helper()
	r := &pathReplayer{
		t: t, listener: &failableListener{},
		discos: [2]key.DiscoPublic{key.NewDisco().Public(), key.NewDisco().Public()},
	}
	r.c = newListenerTestConn(t, Options{
		DirectPathRecovery: true,
		DirectPathFunc: func(peer key.NodePublic, p DirectPath) {
			if w := r.world; w != nil && peer == w.nk {
				w.published = append(w.published, p)
			}
		},
		DirectPathProgress: func(key.NodePublic, time.Time) (time.Time, time.Time, bool) {
			return r.world.progressSent, r.world.progressAt, !r.world.progressSent.IsZero()
		},
	}, r.listener)
	synctest.Wait()
	r.c.logf = logger.Discard
	r.c.mu.Lock()
	r.c.endpointsUpdateActive = true // ReSTUN coalesces instead of starting a netcheck.
	r.c.mu.Unlock()
	t.Cleanup(func() {
		r.c.mu.Lock()
		r.c.endpointsUpdateActive = false
		r.c.mu.Unlock()
	})
	return r
}

func (r *pathReplayer) discoName(k key.DiscoPublic) string {
	switch k {
	case r.discos[0]:
		return "K1"
	case r.discos[1]:
		return "K2"
	case key.DiscoPublic{}:
		return "NoDisco"
	}
	r.t.Fatalf("an unknown disco key %v", k)
	return ""
}

func (r *pathReplayer) addrName(a netip.AddrPort) string {
	switch a {
	case pathReplayA:
		return "A"
	case pathReplayB:
		return "B"
	case netip.AddrPort{}:
		return "NoAddr"
	}
	r.t.Fatalf("an unknown address %v", a)
	return ""
}

// newWorld replaces the last world's peer with a new one that holds the disco key named name.
func (r *pathReplayer) newWorld(name string) *pathReplayWorld {
	if old := r.world; old != nil {
		r.c.RemovePeer(old.nid)
		old.settle()
	}
	r.nodes++
	w := &pathReplayWorld{
		r: r, nid: r.nodes, nk: key.NewNode().Public(), cur: 1, eDisco: name,
		setp: "idle", todo: "{}", reb: "idle", queue: [2]string{"<<>>", "<<>>"},
	}
	r.world = w
	w.upsert(name)
	w.ep[0] = w.lookup()
	w.settle()
	w.base = mono.Now()
	w.last[0] = w.base
	return w
}

func (w *pathReplayWorld) upsert(name string) {
	k := w.r.discos[0]
	if name == "K2" {
		k = w.r.discos[1]
	}
	w.r.c.UpsertPeer((&tailcfg.Node{
		ID: w.nid, Key: w.nk, DiscoKey: k, Endpoints: []netip.AddrPort{pathReplayA, pathReplayB},
	}).View())
}

func (w *pathReplayWorld) lookup() *endpoint {
	w.r.c.mu.Lock()
	defer w.r.c.mu.Unlock()
	de, ok := w.r.c.peerMap.endpointForNodeKey(w.nk)
	if !ok {
		w.r.t.Fatal("the peer has no endpoint")
	}
	return de
}

// settle stops every timer of w's endpoints and drops their outstanding pings: in the model a timer fires only as its
// own step, and a ping exists only as the pong that answers it. It also marks a DirectPathProgress call as running,
// so that no event starts one: a call returns only as the model's own step.
func (w *pathReplayWorld) settle() {
	synctest.Wait()
	for _, de := range w.ep {
		if de == nil {
			continue
		}
		de.mu.Lock()
		de.stopHeartbeatLocked()
		de.progressAsking = true
		if de.livenessTimer != nil {
			de.livenessTimer.Stop()
		}
		for tx, sp := range de.sentPing {
			sp.timer.Stop()
			delete(de.sentPing, tx)
		}
		de.mu.Unlock()
	}
}

// tick is the model's tick of an instant: the tick it lies in if it was set by a step of that tick, and for an end of a
// window or a trust bound, the first tick at which it has passed.
func (w *pathReplayWorld) tick(m mono.Time) int {
	if m.IsZero() {
		return 0
	}
	d := m.Sub(w.base)
	n := int(d / pathReplayTick)
	if d%pathReplayTick >= time.Millisecond {
		n++
	}
	return n
}

// instant is when a ping or packet of tick at left, after sent rebind resets: after every step of the tick so far, or
// just before the next reset if that happened in the tick.
func (w *pathReplayWorld) instant(sent, at int) mono.Time {
	if sent < len(w.resets) && w.resets[sent] <= w.last[at] {
		return w.resets[sent] - 1
	}
	return w.last[at] + 1
}

// left reports whether a ping or packet of instance i can have left at tick at after sent rebind resets: the instance
// existed then, and a reset had not yet passed.
func (w *pathReplayWorld) left(i, sent, at int) bool {
	return sent >= w.born[i] && (sent >= len(w.resets) || at <= w.tick(w.resets[sent]))
}

func (w *pathReplayWorld) alive(i int) bool {
	de := w.ep[i]
	if de == nil {
		return false
	}
	de.mu.Lock()
	defer de.mu.Unlock()
	return !de.removed
}

func (w *pathReplayWorld) kind(i int) string {
	if w.queue[i] == "<<>>" {
		return ""
	}
	return strings.Trim(pathReplaySplit(w.queue[i])[0], `"`)
}

// connHeld reports whether a publication on its way holds Conn.mu.
func (w *pathReplayWorld) connHeld() bool {
	for i := range w.queue {
		switch w.kind(i) {
		case "pong", "newEndpoint", "discoChange", "rebindReset", "remove":
			return true
		}
	}
	return false
}

func (w *pathReplayWorld) noKind(kinds ...string) bool {
	for i := range w.queue {
		for _, k := range kinds {
			if w.kind(i) == k {
				return false
			}
		}
	}
	return true
}

// pathReplayInstance is one instance as the model holds it: addresses as the code's, keys as the model names them,
// instants as ticks.
type pathReplayInstance struct {
	born, alive, pubNZ, held        bool
	best, heldAddr                  netip.AddrPort
	disco, heldDisco                string
	trust, lu, fresh, fe, since     int
	conf, asked, heldSent, heldRecv int
}

// instance is instance i in the model's terms.
func (w *pathReplayWorld) instance(i int) pathReplayInstance {
	s := pathReplayInstance{disco: "NoDisco", heldDisco: "NoDisco"}
	de := w.ep[i]
	if de == nil {
		return s
	}
	de.mu.Lock()
	defer de.mu.Unlock()
	s.born, s.alive = true, !de.removed
	s.best, s.pubNZ = de.bestAddr.ap, de.published.Addr.IsValid()
	s.trust, s.lu, s.since = w.tick(de.trustBestAddrUntil), w.tick(de.liveUntil), w.tick(de.bestAddrSince)
	s.conf = w.tick(max(de.bestAddrAt, de.lastProofAt))
	if h := de.heldPong; !h.sentAt.IsZero() {
		s.held, s.heldAddr, s.heldDisco = true, h.addr.ap, w.r.discoName(h.disco)
		s.heldSent, s.heldRecv = w.tick(h.sentAt), w.tick(h.at)
	}
	// A removed endpoint takes no more pongs, so what decides them is not the model's.
	if !de.removed {
		s.fresh = max(w.tick(de.freshAfter), w.tick(w.forgot[i]))
		s.disco, s.fe = w.r.discoName(de.disco.Load().key()), w.fe[i]
	}
	// The model's tick of the last answer is one more than the clock's, and zero before the first.
	if !de.progressAskedAt.IsZero() {
		s.asked = w.tick(de.progressAskedAt) + 1
	}
	return s
}

// instanceState is instance i as the model writes it.
func (w *pathReplayWorld) instanceState(i int) string {
	s := w.instance(i)
	n, b := strconv.Itoa, pathReplayBool
	held := pathReplayTuple(b(s.held), w.r.addrName(s.heldAddr), s.heldDisco, n(s.heldSent), n(s.heldRecv))
	return pathReplayTuple(b(s.born), b(s.alive), w.r.addrName(s.best), n(s.trust), n(s.lu), n(s.fresh), s.disco,
		b(s.pubNZ), n(s.fe), n(s.since), n(s.conf), n(s.asked), held)
}

// takes reports whether magicsock takes c, one of w.calls, so that the model has an edge for it. A call that is
// refused and one that changes nothing leave the endpoint the same, so only this tells a missing edge from a refusal.
// It states the guards of the model's steps over what the test reads from the endpoint.
func (w *pathReplayWorld) takes(c pathReplayCall) bool {
	switch c.name {
	case "RemovePeer", "SwapDisco":
		// Both end trust, so they publish a clear if the last publication was not one, and that needs Conn.mu.
		return !w.connHeld() || !w.instance(w.cur-1).pubNZ
	case "PingTimeout", "SendError", "Liveness", "Poll", "CallMeMaybe", "NewEndpoint", "Take", "Progress", "Pong":
	default:
		return true // a step of the engine, the network or the clock: calls lists it only when it can happen
	}
	s := w.instance(c.i - 1)
	trusted := w.now < min(s.lu, s.trust)
	fresh := s.fresh
	if s.lu != 0 && w.now >= s.lu {
		fresh = max(fresh, s.lu)
	}
	silent := func(at int) bool { return s.alive && trusted && at >= s.conf+pathReplaySuspectTicks }
	answered := s.asked > 0 && (!s.best.IsValid() || s.asked > s.conf+pathReplaySuspectTicks)
	switch c.name {
	case "PingTimeout":
		return s.alive && s.best.IsValid() && s.lu == 0
	case "Liveness":
		return s.alive && s.best.IsValid() && s.lu != 0 && w.now >= s.lu
	case "Poll":
		return s.asked <= w.now
	case "NewEndpoint":
		// It publishes only the clear of a path that is no longer trusted, and that needs Conn.mu.
		return !w.connHeld() || !s.pubNZ || s.best.IsValid() && trusted
	case "Take":
		return s.held && answered
	case "Progress":
		return s.best.IsValid() && trusted && c.sent >= s.fe && c.at >= s.since && c.at >= fresh &&
			c.recv+pathReplayPubTicks >= s.lu && w.now < c.recv+pathReplayPubTicks
	case "Pong":
		if c.sent < s.fe || c.at < fresh {
			return false
		}
		other := c.arg != w.r.addrName(s.best)
		// A pong that takes or renews the path publishes under Conn.mu; a kept reply publishes nothing.
		renews := !other || c.better || !trusted || silent(c.at) && answered
		keeps := other && silent(c.at) && !answered && !(s.held && silent(s.heldSent) && !c.kept)
		return renews && !w.connHeld() || !c.better && trusted && keeps
	default:
		return true // SendError and CallMeMaybe reach every endpoint there is
	}
}

// state is the world as PathPublicationEdges prints it.
func (w *pathReplayWorld) state() string {
	return pathReplayTuple(strconv.Itoa(w.now), w.eDisco, strconv.Quote(w.setp), w.todo, strconv.Quote(w.reb),
		strconv.Itoa(w.epoch), strconv.Itoa(w.ev), strconv.Itoa(w.cur), w.instanceState(0), w.instanceState(1),
		w.queue[0], w.queue[1])
}

// pathReplayFields is what a call can change that state rounds to ticks. A world whose fields a call left alone can
// take the next call.
type pathReplayFields struct {
	best                                        epAddr
	at, since, trust, fresh, live, proof, asked mono.Time
	held                                        heldPong
	published                                   DirectPath
	disco                                       *endpointDisco
	removed                                     bool
}

func (w *pathReplayWorld) fields() (f [2]pathReplayFields) {
	for i, de := range w.ep {
		if de == nil {
			continue
		}
		de.mu.Lock()
		f[i] = pathReplayFields{
			de.bestAddr.epAddr, de.bestAddrAt, de.bestAddrSince, de.trustBestAddrUntil, de.freshAfter, de.liveUntil,
			de.lastProofAt, de.progressAskedAt, de.heldPong, de.published, de.disco.Load(), de.removed,
		}
		f[i].held.addr.latency = 0
		de.mu.Unlock()
	}
	return f
}

// calls is the test's own account of what can happen in w, so that a step missing from the model's edges shows.
func (w *pathReplayWorld) calls() []pathReplayCall {
	var calls []pathReplayCall
	call := func(name string) { calls = append(calls, pathReplayCall{name: name}) }
	if w.now < pathReplayMaxTick {
		call("Tick")
	}
	if w.setp == "idle" && w.reb == "idle" && w.ev < pathReplayMaxEvents {
		// The engine leases one replacement endpoint per peer, after the last one is gone.
		replaced := w.cur == 1 && !w.alive(0) && !w.alive(1)
		for _, next := range []string{"NoDisco", "K1", "K2"} {
			if next != w.eDisco && (w.eDisco != "NoDisco" || replaced) {
				calls = append(calls, pathReplayCall{name: "SetPeersStart", arg: next})
			}
		}
	}
	if w.setp == "gap" && w.todo == "{}" && w.noKind("remove", "discoChange") {
		call("SetPeersEnd")
	}
	switch {
	case w.reb == "idle" && w.setp == "idle" && w.epoch < pathReplayMaxEpoch && w.ev < pathReplayMaxEvents:
		call("RebindDrop1")
	case w.reb == "dropped" && w.kind(0) == "" && w.kind(1) == "":
		calls = append(calls,
			pathReplayCall{name: "RebindMagic", ok: false}, pathReplayCall{name: "RebindMagic", ok: true})
	case w.reb == "reset" && w.noKind("rebindReset"):
		call("RebindDrop2")
	case w.reb == "second" && !w.connHeld():
		call("RebindEnd")
	default:
	}
	current := w.cur - 1
	switch {
	case w.todo == `{"remove"}` && w.alive(current) && w.kind(current) == "":
		call("RemovePeer")
	case w.todo == `{"swap"}` && w.alive(current) && w.kind(current) == "":
		call("SwapDisco")
	case w.todo == `{"add"}` && w.cur == 1 && !w.alive(0) && !w.alive(1):
		call("AddPeer")
	default:
	}
	for i, de := range w.ep {
		switch {
		case de == nil:
		case w.kind(i) != "":
			// Its mutator holds the endpoint's lock until the engine has the publication.
			calls = append(calls, pathReplayCall{name: "Publish", i: i + 1})
		default:
			calls = w.endpointCalls(calls, i)
		}
	}
	return calls
}

// endpointCalls appends the calls instance i can take.
func (w *pathReplayWorld) endpointCalls(calls []pathReplayCall, i int) []pathReplayCall {
	for _, name := range []string{"PingTimeout", "SendError", "Liveness", "Poll", "CallMeMaybe"} {
		calls = append(calls, pathReplayCall{name: name, i: i + 1})
	}
	calls = append(calls,
		pathReplayCall{name: "Take", i: i + 1, ok: false}, pathReplayCall{name: "Take", i: i + 1, ok: true})
	if !w.alive(i) {
		return calls
	}
	calls = append(calls, pathReplayCall{name: "NewEndpoint", i: i + 1})
	de := w.ep[i]
	de.mu.Lock()
	best, held := de.bestAddr.ap, de.heldPong
	de.mu.Unlock()
	for sent := range w.epoch + 1 {
		for at := range w.now + 1 {
			if !w.left(i, sent, at) {
				continue
			}
			for recv := at; recv <= w.now; recv++ {
				calls = append(calls, pathReplayCall{name: "Progress", i: i + 1, sent: sent, at: at, recv: recv})
			}
			if w.instant(sent, at) < w.forgot[i] {
				continue // the code forgot the ping, so no pong answers it
			}
			for _, addr := range []netip.AddrPort{pathReplayA, pathReplayB} {
				for bits := range 4 {
					better, kept := bits&1 != 0, bits&2 != 0
					// The choices exist only between two addresses.
					if better && addr == best ||
						kept && (addr == best || held.sentAt.IsZero() || held.addr.ap == addr) {
						continue
					}
					calls = append(calls, pathReplayCall{
						name: "Pong", i: i + 1, arg: w.r.addrName(addr), sent: sent, at: at, better: better, kept: kept,
					})
				}
			}
		}
	}
	return calls
}

// do takes one call, a microsecond after the last.
func (w *pathReplayWorld) do(c pathReplayCall) {
	t := w.r.t
	t.Helper()
	time.Sleep(time.Microsecond)
	if c.name == "Tick" {
		w.now++
		time.Sleep(w.base.Add(time.Duration(w.now) * pathReplayTick).Sub(mono.Now()))
		w.last[w.now] = mono.Now()
		return
	}
	// A sentinel ping shows whether the call made an endpoint forget its pings.
	var sentinel stun.TxID
	planted := [2]bool{}
	for i, de := range w.ep {
		if de == nil {
			continue
		}
		de.mu.Lock()
		de.sentPing[sentinel] = sentPing{
			to: epAddr{ap: pathReplayA}, at: mono.Now(), timer: pathReplayTimer(), purpose: pingDiscovery,
		}
		planted[i] = true
		de.mu.Unlock()
	}
	w.published = nil
	w.progressSent, w.progressAt = time.Time{}, time.Time{}
	target := c.i - 1
	switch c.name {
	case "SetPeersStart":
		switch {
		case w.eDisco == "NoDisco":
			w.todo = `{"add"}`
		case c.arg == "NoDisco":
			w.todo = `{"remove"}`
		default:
			w.todo = `{"swap"}`
		}
		w.eDisco, w.setp, w.ev = c.arg, "gap", w.ev+1
	case "SetPeersEnd":
		w.setp = "idle"
	case "RebindDrop1":
		w.reb, w.ev = "dropped", w.ev+1
	case "RebindMagic":
		target = w.cur - 1
		reset := mono.Now()
		w.r.listener.refuse.Store(!c.ok)
		w.r.c.Rebind()
		w.r.listener.refuse.Store(false)
		w.resets = append(w.resets, reset)
		w.epoch, w.reb = w.epoch+1, "reset"
		for i, de := range w.ep {
			if w.alive(i) {
				de.mu.Lock()
				if de.freshAfter >= reset {
					w.fe[i] = w.epoch
				}
				de.mu.Unlock()
			}
		}
	case "RebindDrop2":
		w.reb = "second"
	case "RebindEnd":
		w.reb = "idle"
	case "RemovePeer":
		target = w.cur - 1
		w.r.c.RemovePeer(w.nid)
		w.todo = "{}"
	case "SwapDisco":
		target = w.cur - 1
		w.upsert(w.eDisco)
		w.todo = "{}"
	case "AddPeer":
		w.upsert(w.eDisco)
		w.ep[1], w.cur, w.todo = w.lookup(), 2, "{}"
		w.born[1], w.fe[1] = w.epoch, w.epoch
		target = 1
	case "Publish":
		w.queue[target] = "<<>>"
	case "NewEndpoint":
		w.upsert(w.r.discoName(w.ep[target].disco.Load().key()))
	case "CallMeMaybe":
		w.ep[target].handleCallMeMaybe(&disco.CallMeMaybe{})
	case "PingTimeout":
		w.pingTimeout(w.ep[target])
	case "SendError":
		w.ep[target].noteBadEndpoint(epAddr{ap: pathReplayPathOrA(w.ep[target])})
	case "Liveness":
		pathReplayExpire(w.ep[target])
	case "Poll":
		pathReplayPoll(w.ep[target])
	case "Progress":
		sent, recv := w.instant(c.sent, c.at), w.last[c.recv]+2
		wall, now := time.Now(), mono.Now()
		w.progressSent, w.progressAt = wall.Add(-now.Sub(sent)), wall.Add(-now.Sub(recv))
		pathReplayPoll(w.ep[target])
		w.use(c.at, sent)
		w.use(c.recv, recv)
	case "Take":
		if c.ok {
			w.ep[target].takeHeldPong()
		} else {
			pathReplayTakeNoCandidate(w.ep[target])
		}
	case "Pong":
		w.pong(w.ep[target], c)
	default:
	}
	synctest.Wait()
	switch {
	case len(w.published) > 1:
		t.Fatalf("%s published %d values", c.event(), len(w.published))
	case len(w.published) == 1:
		p := w.published[0]
		w.queue[target] = pathReplayTuple(strconv.Quote(pathReplayPublication[c.name]), w.r.addrName(p.Addr),
			w.r.discoName(p.Disco), strconv.Itoa(w.tick(p.ValidUntil)))
	default:
	}
	for i, de := range w.ep {
		if de == nil || !planted[i] {
			continue
		}
		de.mu.Lock()
		if _, ok := de.sentPing[sentinel]; !ok {
			w.forgot[i] = mono.Now()
		}
		de.mu.Unlock()
	}
	w.settle()
	w.last[w.now] = mono.Now()
}

// use records an instant of a tick that has passed, so that a later one of that tick comes after it.
func (w *pathReplayWorld) use(tick int, m mono.Time) {
	if tick < w.now {
		w.last[tick] = max(w.last[tick], m)
	}
}

func pathReplayTimer() *time.Timer {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	return timer
}

// pathReplayPathOrA is the best address of de, or A without one.
func pathReplayPathOrA(de *endpoint) netip.AddrPort {
	de.mu.Lock()
	defer de.mu.Unlock()
	if de.bestAddr.ap.IsValid() {
		return de.bestAddr.ap
	}
	return pathReplayA
}

// pingTimeout times out a ping to the best address that left now.
func (*pathReplayWorld) pingTimeout(de *endpoint) {
	to := pathReplayPathOrA(de)
	tx := stun.NewTxID()
	de.mu.Lock()
	de.sentPing[tx] = sentPing{to: epAddr{ap: to}, at: mono.Now(), timer: pathReplayTimer(), purpose: pingHeartbeat}
	de.mu.Unlock()
	de.discoPingTimeout(tx)
}

// pathReplayExpire runs the silence timer of de if it is due.
func pathReplayExpire(de *endpoint) {
	de.mu.Lock()
	addr, until := de.bestAddr.epAddr, de.liveUntil
	due := de.livenessTimer != nil && !until.IsZero() && !mono.Now().Before(until)
	de.mu.Unlock()
	if due {
		de.onSilenceExpiry(addr, until)
	}
}

// pathReplayPoll asks DirectPathProgress once. takeHeldPong, which follows the answer, is the model's own step, so
// the kept reply is out of its way meanwhile.
func pathReplayPoll(de *endpoint) {
	de.mu.Lock()
	held := de.heldPong
	de.heldPong = heldPong{}
	de.mu.Unlock()
	de.pollDirectPathProgress(time.Time{})
	de.mu.Lock()
	de.heldPong = held
	de.mu.Unlock()
}

// pathReplayTakeNoCandidate runs takeHeldPong with the kept reply's address no longer a candidate.
func pathReplayTakeNoCandidate(de *endpoint) {
	de.mu.Lock()
	addr := de.heldPong.addr.ap
	state := de.endpointState[addr]
	delete(de.endpointState, addr)
	de.mu.Unlock()
	de.takeHeldPong()
	de.mu.Lock()
	defer de.mu.Unlock()
	if state != nil {
		de.endpointState[addr] = state
	}
}

// pong delivers a pong that answers a ping of tick c.at, as the disco receive path does.
func (w *pathReplayWorld) pong(de *endpoint, c pathReplayCall) {
	addr := pathReplayA
	if c.arg == "B" {
		addr = pathReplayB
	}
	at := w.instant(c.sent, c.at)
	// The latency of a pong is its round trip on the test's clock, microseconds or seconds, so the latency of the
	// address it is compared with decides which is better.
	latency := func(better bool) time.Duration {
		if better {
			return time.Hour
		}
		return 0
	}
	tx := stun.NewTxID()
	de.mu.Lock()
	if de.bestAddr.ap != addr {
		de.bestAddr.latency = latency(c.better)
	}
	if de.heldPong.addr.ap != addr {
		de.heldPong.addr.latency = latency(c.kept)
	}
	de.sentPing[tx] = sentPing{
		to: epAddr{ap: addr}, at: at, timer: pathReplayTimer(), purpose: pingHeartbeat,
		suspectAfter: de.directPathSuspectAfterLocked(at),
	}
	discoKey := de.disco.Load().key()
	de.mu.Unlock()
	w.r.c.mu.Lock()
	known := de.handlePongConnLocked(&disco.Pong{TxID: tx, Src: addr}, &discoInfo{discoKey: discoKey}, epAddr{ap: addr})
	w.r.c.mu.Unlock()
	if !known {
		w.r.t.Fatalf("%s: the pong matched no ping", c.event())
	}
	w.use(c.at, at)
}

// pathReplayAudit fails on a field of endpoint that the replay has not placed. A new one is either part of a state or
// cannot change what the replayed calls do.
func pathReplayAudit(t *testing.T) {
	t.Helper()
	const (
		state  = "compared in every state"
		inputs = "set by the calls the test makes"
		timers = "timers and probing, which the test drives itself"
		fixed  = "fixed for the life of the endpoint"
		unused = "read by no replayed call"
	)
	placed := map[string]string{
		"bestAddr": state, "bestAddrAt": state, "bestAddrSince": state, "trustBestAddrUntil": state,
		"freshAfter": state, "liveUntil": state, "lastProofAt": state, "progressAskedAt": state, "heldPong": state,
		"published": state,
		"disco":     state, "removed": state,

		"sentPing": inputs, "endpointState": inputs, "pathDisco": "compared as the key of every publication",

		"heartBeatTimer": timers, "heartbeatGen": timers, "livenessTimer": timers, "idleBackoff": timers,
		"lastFullPing": timers, "lastCallMeMaybe": timers, "progressAsking": timers, "progressOwed": timers,

		"c": fixed, "nodeID": fixed, "publicKey": fixed, "publicKeyHex": fixed, "fakeWGAddr": fixed, "nodeAddr": fixed,
		"mu": fixed, "isWireguardOnly": fixed,

		"lastRecvWG": unused, "lastRecvUDPAny": unused, "numStopAndResetAtomic": unused, "debugUpdates": unused,
		"lastSendExt": unused, "lastSendAny": unused, "lastSendData": unused, "lastUDPRelayPathDiscovery": unused,
		"derpAddr": unused, "isCallMeMaybeEP": unused, "lastNonBestIOAt": unused, "heartbeatDisabled": unused,
		"probeUDPLifetime": unused, "expired": unused, "relayCapable": unused,
	}
	fields := reflect.TypeFor[endpoint]()
	for field := range fields.Fields() {
		name := field.Name
		if placed[name] == "" {
			t.Fatalf("endpoint.%s is not classified", name)
		}
		delete(placed, name)
	}
	if len(placed) != 0 {
		t.Fatalf("classified fields that endpoint does not have: %v", placed)
	}
}

// TestPathPublicationReplay drives the endpoint through every step of Shunpike's model of direct-path publication, from
// every state the model reaches. Each call magicsock takes has exactly one edge, and the endpoint ends in the edge's
// state. A call it refuses has none, and the endpoint does not move.
func TestPathPublicationReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: Shunpike's scripts/verify-formal.sh sets it to the model's edges")
	}
	pathReplayAudit(t)
	graph := readPathReplayGraph(t, path)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		recoveryTestTimeouts(t)
		replayPathGraph(newPathReplayer(t), graph)
	})
}

func replayPathGraph(r *pathReplayer, graph pathReplayGraph) {
	t := r.t
	t.Helper()
	// reached holds, for each state, the state and call it was first reached by.
	type step struct {
		from string
		call pathReplayCall
	}
	reached := map[string]step{}
	var order []string
	var first string
	for _, d := range []string{"K1", "K2"} {
		if s := r.newWorld(d).state(); graph[s] != nil {
			first, order = d, []string{s}
			reached[s] = step{}
			break
		}
	}
	if first == "" {
		t.Fatalf("the model has no edge from the initial state %s", r.newWorld("K1").state())
	}
	history := func(state string) []step {
		var steps []step
		for s := state; reached[s].from != ""; s = reached[s].from {
			steps = append([]step{reached[s]}, steps...)
		}
		return steps
	}
	describe := func(state string, c pathReplayCall) string {
		var b strings.Builder
		for _, s := range history(state) {
			b.WriteString(s.call.event() + "\n")
		}
		return fmt.Sprintf("after\n%sat %s\ncall %s", b.String(), state, c.event())
	}
	build := func(state string) *pathReplayWorld {
		w := r.newWorld(first)
		for _, s := range history(state) {
			w.do(s.call)
		}
		if got := w.state(); got != state {
			t.Fatalf("a second run of a history ends at %s, the first at %s", got, state)
		}
		return w
	}

	driven := 0
	for n := 0; n < len(order); n++ {
		from := order[n]
		w := build(from)
		calls := w.calls()
		takes := make([]bool, len(calls))
		for i, c := range calls {
			takes[i] = w.takes(c)
		}
		stale := false
		for i, c := range calls {
			to, has := graph[from][c.event()]
			switch {
			case has == takes[i]:
			case has:
				t.Fatalf("an edge for a call magicsock refuses %s", describe(from, c))
			default:
				t.Fatalf("no edge %s", describe(from, c))
			}
			if !has && c.connLocked() && !stale && w.connHeld() {
				continue // the code would wait for Conn.mu
			}
			if stale {
				w, stale = build(from), false
				if !has && c.connLocked() && w.connHeld() {
					continue
				}
			}
			if has {
				driven++
			}
			want := to
			if !has {
				want = from
				// A progress pair that is refused still records that DirectPathProgress answered.
				if polled, ok := graph[from][pathReplayCall{name: "Poll", i: c.i}.event()]; ok && c.name == "Progress" {
					want = polled
				}
			}
			before := w.fields()
			w.do(c)
			got := w.state()
			if got != want {
				t.Fatalf("%s\nthe code is at %s\nthe model says %s (edge: %t)", describe(from, c), got, want, has)
			}
			stale = got != from || w.fields() != before
			if _, seen := reached[got]; !seen {
				reached[got] = step{from, c}
				order = append(order, got)
			}
		}
	}
	edges := 0
	for _, out := range graph {
		edges += len(out)
	}
	if driven != edges {
		for from, out := range graph {
			if _, ok := reached[from]; !ok {
				t.Fatalf("replayed %d of %d edges; the code never reached %s", driven, edges, from)
			}
			calls := map[string]bool{}
			for _, c := range build(from).calls() {
				calls[c.event()] = true
			}
			for event := range out {
				if !calls[event] {
					t.Fatalf("replayed %d of %d edges; no call of the test is %s at %s", driven, edges, event, from)
				}
			}
		}
		t.Fatalf("replayed %d of %d edges", driven, edges)
	}
	t.Logf("replayed %d edges over %d states", edges, len(order))
}
