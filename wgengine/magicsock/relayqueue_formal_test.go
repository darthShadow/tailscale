// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

// This file ties Shunpike's formal/relay_queues model to the relay send path: sendAddr, the data and discovery queues
// of a region connection, and runDerpWriter.
//
// TestRelayQueuesTable records in testdata what one call of sendAddr does for each kind of packet, policy and queue
// condition. The model reads that table.
//
// TestRelayQueuesCapacity fills both queues at their real depths and drains them through the writer.
//
// TestRelayQueuesReplay reads every step TLC generated from the model and makes the same step on a Conn whose writer
// holds each packet until the test lets its relay connection be made, or refuses it. Refusing the connection is how a
// send fails here: derphttp.Client.Send does not report a write that fails on a connection already made. The test
// runs only from Shunpike's scripts/verify-formal.sh.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
)

var updateRelayQueuesTable = flag.Bool("update-relay_queues-table", false, "write testdata/relay_queues_table.tla")

const (
	relayQueueTableFile = "testdata/relay_queues_table.tla"

	// The bounds of the model's Counted.cfg and EdgeEnum.cfg.
	relayQueueDataCap  = 2
	relayQueueDiscoCap = 1
	relayQueueMaxData  = 3
	relayQueueMaxDisco = 2

	// relayQueueWait bounds each wait for a goroutine that the step under test must move.
	relayQueueWait = 10 * time.Second
)

var relayQueueAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)

// relayQueuePacket is a packet the test sends, named as the model names it.
type relayQueuePacket struct {
	disco bool
	id    int
}

func (p relayQueuePacket) kind() string {
	if p.disco {
		return "disco"
	}
	return "data"
}

func (p relayQueuePacket) String() string { return fmt.Sprintf("<<%q,%d>>", p.kind(), p.id) }

func (p relayQueuePacket) payload() []byte {
	var disco byte
	if p.disco {
		disco = 1
	}
	return binary.BigEndian.AppendUint16([]byte{disco}, uint16(p.id))
}

func relayQueueDecode(b []byte) relayQueuePacket {
	return relayQueuePacket{disco: b[0] == 1, id: int(binary.BigEndian.Uint16(b[1:]))}
}

// relayQueueLink stands in for the streams to a relay. It greets each one and keeps every packet written to them.
type relayQueueLink struct {
	greeting []byte
	packets  chan []byte   // the frames of the packets written, in order
	dials    chan struct{} // holdDial announces each dial here
	answers  chan error    // and takes its result from here
}

func newRelayQueueLink(room int) *relayQueueLink {
	greeting := []byte{byte(derp.FrameServerKey), 0, 0, 0, byte(len(derp.Magic) + derp.KeyLen)}
	greeting = key.NewNode().Public().AppendTo(append(greeting, derp.Magic...))
	return &relayQueueLink{
		greeting: greeting, packets: make(chan []byte, room), dials: make(chan struct{}), answers: make(chan error),
	}
}

func (link *relayQueueLink) dial(context.Context, string) (net.Conn, error) {
	return &relayQueueStream{link: link, unread: link.greeting, closed: make(chan struct{})}, nil
}

// holdDial makes the stream once the test answers, or fails with the test's answer.
func (link *relayQueueLink) holdDial(ctx context.Context, url string) (net.Conn, error) {
	link.dials <- struct{}{}
	if err := <-link.answers; err != nil {
		return nil, err
	}
	return link.dial(ctx, url)
}

// receive returns the next packet written for peer.
func (link *relayQueueLink) receive(t *testing.T, peer key.NodePublic) relayQueuePacket {
	t.Helper()
	select {
	case frame := <-link.packets:
		body := frame[derp.FrameHeaderLen:]
		if !bytes.Equal(body[:derp.KeyLen], peer.AppendTo(nil)) {
			t.Fatalf("the writer sent to another peer: %x", body[:derp.KeyLen])
		}
		return relayQueueDecode(body[derp.KeyLen:])
	case <-time.After(relayQueueWait):
		t.Fatal("the writer wrote no packet")
		return relayQueuePacket{}
	}
}

type relayQueueStream struct {
	link   *relayQueueLink
	unread []byte
	closed chan struct{}
	once   sync.Once
}

func (s *relayQueueStream) Read(b []byte) (int, error) {
	if len(s.unread) > 0 {
		n := copy(b, s.unread)
		s.unread = s.unread[n:]
		return n, nil
	}
	<-s.closed
	return 0, io.EOF
}

func (s *relayQueueStream) Write(b []byte) (int, error) {
	if len(b) == 0 || derp.FrameType(b[0]) != derp.FrameSendPacket {
		return len(b), nil
	}
	select {
	case s.link.packets <- bytes.Clone(b):
		return len(b), nil
	case <-s.closed:
		return 0, net.ErrClosed
	}
}

func (s *relayQueueStream) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (*relayQueueStream) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*relayQueueStream) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*relayQueueStream) SetDeadline(time.Time) error      { return nil }
func (*relayQueueStream) SetReadDeadline(time.Time) error  { return nil }
func (*relayQueueStream) SetWriteDeadline(time.Time) error { return nil }

// newRelayQueueConn is a Conn with no sockets and a DERP map of one region, and the function that ends it. The replay
// makes too many to leave their ends to t.Cleanup.
func newRelayQueueConn(t *testing.T, opts *Options) (*Conn, func()) {
	t.Helper()
	bus := eventbus.New()
	opts.TestOnlyPacketListener = idlePacketListener{}
	opts.EventBus = bus
	opts.NetMon = netmon.NewStatic()
	opts.Logf = logger.Discard
	opts.HealthTracker = health.NewTracker(bus)
	opts.Metrics = new(usermetric.Registry)
	opts.DisablePortMapper = true
	c, err := NewConn(*opts)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.privateKey = key.NewNode()
	c.derpMap = signalingDERPMap()
	c.derpMapAtomic.Store(c.derpMap)
	c.mu.Unlock()
	close(c.derpStarted)
	return c, func() {
		_ = c.Close()
		bus.Close()
	}
}

func relayQueueClient(c *Conn) *derphttp.Client {
	region := signalingDERPMap().Regions[1]
	c.mu.Lock()
	defer c.mu.Unlock()
	return derphttp.NewRegionClient(c.privateKey, logger.Discard, c.netMon, func() *tailcfg.DERPRegion {
		return region
	})
}

// relayQueueInstall makes data and disco the queues of region 1, with no reader or writer of their own.
func relayQueueInstall(c *Conn, data, disco chan derpWriteRequest) {
	dc := relayQueueClient(c)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeDerp = map[tailcfg.DERPRegionID]activeDerp{
		1: {c: dc, cancel: func() {}, writeCh: data, discoCh: disco, lastWrite: new(time.Time)},
	}
}

func relayQueueRequest(peer key.NodePublic, p relayQueuePacket) derpWriteRequest {
	return derpWriteRequest{relayQueueAddr, peer, p.payload(), p.disco}
}

// relayQueueDrain empties ch and returns what it held, oldest first. Nothing else may be receiving from ch.
func relayQueueDrain(ch chan derpWriteRequest) []derpWriteRequest {
	out := make([]derpWriteRequest, 0, len(ch))
	for len(ch) > 0 {
		out = append(out, <-ch)
	}
	return out
}

func relayQueueFill(ch chan derpWriteRequest, requests []derpWriteRequest) {
	for _, wr := range requests {
		ch <- wr
	}
}

// relayQueueWaiting are the ids of the packets of the senders that wait on a contended queue, in the order they wait,
// one for each attempt of sendAddr. The model names them the same.
var relayQueueWaiting = []int{101, 102, 103}

// relayQueueContend makes those senders wait on the full queue ch, so that each packet a send drops lets the next one
// in. The returned function sends away those still waiting and reports how many got in. Both run only inside a
// testing/synctest bubble.
func relayQueueContend(ch chan derpWriteRequest, peer key.NodePublic, disco bool) func() int {
	var arrived atomic.Int32
	leave := make(chan struct{})
	for _, id := range relayQueueWaiting {
		wr := relayQueueRequest(peer, relayQueuePacket{disco: disco, id: id})
		go func() {
			select {
			case ch <- wr:
				arrived.Add(1)
			case <-leave:
			}
		}()
		synctest.Wait() // this one waits before the next starts
	}
	return func() int {
		synctest.Wait()
		close(leave)
		return int(arrived.Load())
	}
}

func relayQueueIDs(requests []derpWriteRequest) []int {
	ids := make([]int, 0, len(requests))
	for _, wr := range requests {
		ids = append(ids, relayQueueDecode(wr.b).id)
	}
	return ids
}

// The counters that a call of sendAddr can move, in the order the model writes them.
var relayQueueCounterNames = [...]string{"suppressed", "evicted", "queued", "gave-up", "no-writer", "conn-closed"}

type relayQueueCounts [len(relayQueueCounterNames)]int64

func relayQueueCount(c *Conn) relayQueueCounts {
	return relayQueueCounts{
		c.DERPDataSuppressed(), metricSendDERPDropped.Value(), metricSendDERPQueued.Value(),
		metricSendDERPErrorQueue.Value(), metricSendDERPErrorChan.Value(), metricSendDERPErrorClosed.Value(),
	}
}

// moved names the counters that moved since before, as the model writes them.
func (before relayQueueCounts) moved(c *Conn) string {
	moved := make([]string, 0, len(relayQueueCounterNames))
	for i, now := range relayQueueCount(c) {
		switch d := now - before[i]; d {
		case 0:
		case 1:
			moved = append(moved, relayQueueCounterNames[i])
		default:
			moved = append(moved, relayQueueCounterNames[i]+"*"+strconv.FormatInt(d, 10))
		}
	}
	return strings.Join(moved, "+")
}

func relayQueueError(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, errDropDerpPacket):
		return "queue-full"
	case errors.Is(err, errConnClosed):
		return "conn-closed"
	default:
		return err.Error()
	}
}

func relayQueueBool(v bool) string { return strings.ToUpper(strconv.FormatBool(v)) }

// relayQueueRow makes one call of sendAddr under the given policy and queue condition, on queues two deep with one
// packet waiting in the other queue, and returns what it did as a row of the table.
func relayQueueRow(t *testing.T, kind, policy, cond string) string {
	t.Helper()
	relayed := 0
	opts := Options{RelayedDataSent: func(key.NodePublic) { relayed++ }}
	if policy != "unset" {
		opts.RelayedDataAllowed = func(key.NodePublic) bool { return policy == "allow" }
	}
	c, end := newRelayQueueConn(t, &opts)
	defer end()

	peer, isDisco := key.NewNode().Public(), kind == "disco"
	own, other := make(chan derpWriteRequest, 2), make(chan derpWriteRequest, 2)
	other <- relayQueueRequest(peer, relayQueuePacket{disco: !isDisco, id: 1})
	waiting := map[string]int{"room": 1, "full": 2, "contended": 2, "closed": 1, "closing": 2}[cond]
	old := make([]int, 0, waiting)
	for id := 1; id <= waiting; id++ {
		own <- relayQueueRequest(peer, relayQueuePacket{disco: isDisco, id: id})
		old = append(old, id)
	}
	// A queue with no buffer and no reader has no room, so a send to a Conn that is ending can only see that.
	queue := own
	if cond == "closing" {
		queue = make(chan derpWriteRequest)
	}
	if isDisco {
		relayQueueInstall(c, other, queue)
	} else {
		relayQueueInstall(c, queue, other)
	}
	arrivals := func() int { return 0 }
	switch cond {
	case "contended":
		arrivals = relayQueueContend(own, peer, isDisco)
	case "closed":
		_ = c.Close()
	case "closing":
		c.connCtxCancel()
	default:
	}

	before := relayQueueCount(c)
	sent, err := c.sendAddr(relayQueueAddr, peer, relayQueuePacket{disco: isDisco, id: 9}.payload(), isDisco, false)
	moved := before.moved(c)

	// had is every packet the queue held or took in, oldest first. The call keeps a tail of it.
	had := append(slices.Clone(old), relayQueueWaiting[:arrivals()]...)
	left := relayQueueIDs(relayQueueDrain(own))
	queues := slices.Contains(left, 9)
	if queues {
		had = append(had, 9)
	}
	drops := len(had) - len(left)
	if drops < 0 || !slices.Equal(left, had[drops:]) {
		t.Errorf("%s, %s, %s: the queue had %v and kept %v", kind, policy, cond, had, left)
	}
	if got := relayQueueIDs(relayQueueDrain(other)); !slices.Equal(got, []int{1}) {
		t.Errorf("%s, %s, %s: the call changed the other queue to %v", kind, policy, cond, got)
	}
	return fmt.Sprintf("  <<<<%q, %q, %q>>, <<%s, %q, %q, %d, %s, %d>>>>",
		kind, policy, cond, relayQueueBool(sent), relayQueueError(err), moved,
		drops, relayQueueBool(queues), relayed)
}

func TestRelayQueuesTable(t *testing.T) {
	rows := make([]string, 0, 36)
	synctest.Test(t, func(t *testing.T) {
		for _, kind := range []string{"data", "disco"} {
			for _, policy := range []string{"unset", "allow", "refuse"} {
				for _, cond := range []string{"empty", "room", "full", "contended", "closed", "closing"} {
					rows = append(rows, relayQueueRow(t, kind, policy, cond))
				}
			}
		}
	})
	got := "---- MODULE relay_queues_table ----\n" +
		"\\* Generated by TestRelayQueuesTable; do not edit.\n" +
		"Rows == {\n" + strings.Join(rows, ",\n") + "\n}\n====\n"
	if *updateRelayQueuesTable {
		if err := os.WriteFile(relayQueueTableFile, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(relayQueueTableFile)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	code, committed := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range min(len(code), len(committed)) {
		if code[i] != committed[i] {
			t.Fatalf("table differs at line %d\ncode:      %s\ncommitted: %s", i+1, code[i], committed[i])
		}
	}
	t.Fatalf("table differs in length: the code gives %d lines, the file has %d", len(code), len(committed))
}

// At the real depths, a full queue drops its own oldest and nothing of the other, and the writer does not leave one
// queue waiting until the other is empty.
func TestRelayQueuesCapacity(t *testing.T) {
	link, peer := newRelayQueueLink(derpWriteQueueDepth+derpDiscoQueueDepth), key.NewNode().Public()
	c, end := newRelayQueueConn(t, &Options{SignalingRegions: map[int]SignalingRegion{1: {Dial: link.dial}}})
	defer end()

	// The writer starts once the region's previous connection has closed.
	previous := syncs.NewWaitGroupChan()
	previous.Add(1)
	c.mu.Lock()
	c.activeDerp = map[tailcfg.DERPRegionID]activeDerp{}
	c.prevDerp = map[tailcfg.DERPRegionID]*syncs.WaitGroupChan{1: previous}
	c.mu.Unlock()

	dropped := metricSendDERPDropped.Value()
	for _, q := range []struct {
		disco bool
		depth int
	}{{false, derpWriteQueueDepth}, {true, derpDiscoQueueDepth}} {
		for id := range q.depth + 1 {
			p := relayQueuePacket{disco: q.disco, id: id}
			if sent, err := c.sendAddr(relayQueueAddr, peer, p.payload(), p.disco, false); !sent || err != nil {
				t.Fatalf("sendAddr %v: sent=%t err=%v", p, sent, err)
			}
		}
	}
	if got := metricSendDERPDropped.Value() - dropped; got != 2 {
		t.Errorf("%d packets dropped, want one from each queue", got)
	}
	previous.Decr()

	got := map[string][]int{}
	early := map[string]int{}
	for i := range derpWriteQueueDepth + derpDiscoQueueDepth {
		p := link.receive(t, peer)
		got[p.kind()] = append(got[p.kind()], p.id)
		// The writer picks at random while both queues wait, so as many picks as the data queue holds are all of
		// one kind once in two billion runs.
		if i < derpWriteQueueDepth {
			early[p.kind()]++
		}
	}
	for kind, depth := range map[string]int{"data": derpWriteQueueDepth, "disco": derpDiscoQueueDepth} {
		want := make([]int, 0, depth)
		for id := 1; id <= depth; id++ {
			want = append(want, id)
		}
		if !slices.Equal(got[kind], want) {
			t.Errorf("%s packets written: %v, want all but the oldest, in order", kind, got[kind])
		}
	}
	if len(early) != 2 {
		t.Errorf("the first %d sends were all of one kind: %v", derpWriteQueueDepth, early)
	}
}

// relayQueueCall is a step of the model with its argument, both as TLC prints them.
type relayQueueCall struct{ name, arg string }

func (c relayQueueCall) String() string { return c.name + "(" + c.arg + ")" }

var relayQueueCalls = []relayQueueCall{
	{"SamplePolicyAdmit", `"-"`},
	{"SamplePolicyRefuse", `"-"`},
	{"EnqueueData", "FALSE"},
	{"EnqueueData", "TRUE"},
	{"EnqueueDisco", "FALSE"},
	{"EnqueueDisco", "TRUE"},
	{"WriterDequeueDisco", `"-"`},
	{"WriterDequeueData", `"-"`},
	{"RelaySendOK", `"-"`},
	{"RelaySendFail", `"-"`},
	{"ToggleStall", `"-"`},
	{"Close", `"-"`},
	{"Terminal", `"-"`},
}

var relayQueueClose = relayQueueCall{"Close", `"-"`}

type relayQueueResult struct {
	sent bool
	err  error
}

// relayQueueWorld is one run of the code: a Conn with two queues two and one deep, and the writer's side of them.
type relayQueueWorld struct {
	c           *Conn
	end         func() // ends c, nil for a Conn that other worlds use too
	peer        key.NodePublic
	link        *relayQueueLink
	data, disco chan derpWriteRequest

	// The data sender stops in the policy, which admit tells it to answer with yes.
	admit         bool
	asked, resume chan struct{}
	result        chan relayQueueResult
	pending       int

	held  *relayQueuePacket
	relay *derphttp.Client   // the connection the writer is making to send held
	stop  context.CancelFunc // ends the writer
	done  <-chan struct{}    // closed when the writer has returned

	dataN, discoN       int
	refused, queuedData []int
	queuedDisco, sent   int
	relayed             int // calls of RelayedDataSent
	refilled            int // packets that waiting senders put into a queue
	queued, failed      int64
	evicted             int64
}

func newRelayQueueWorld(t *testing.T, c *Conn, end func()) *relayQueueWorld {
	t.Helper()
	w := &relayQueueWorld{
		c: c, end: end, peer: key.NewNode().Public(), link: newRelayQueueLink(1),
		data:  make(chan derpWriteRequest, relayQueueDataCap),
		disco: make(chan derpWriteRequest, relayQueueDiscoCap),
		asked: make(chan struct{}), resume: make(chan struct{}), result: make(chan relayQueueResult, 1),
		queued: metricSendDERPQueued.Value(), failed: metricSendDERPError.Value(),
		evicted: metricSendDERPDropped.Value(),
	}
	relayQueueInstall(c, w.data, w.disco)
	c.relayedDataAllowed = func(key.NodePublic) bool {
		if !w.admit {
			return false
		}
		w.asked <- struct{}{}
		<-w.resume
		return true
	}
	c.relayedDataSent = func(key.NodePublic) { w.relayed++ }
	return w
}

// close ends what the world still has running.
func (w *relayQueueWorld) close(t *testing.T) {
	t.Helper()
	if w.pending != 0 {
		w.resume <- struct{}{}
		<-w.result
	}
	if w.held != nil {
		w.finish(t, nil)
	}
	if w.end != nil {
		w.end()
	}
}

func (w *relayQueueWorld) closed() bool {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	return w.c.closed
}

// enabled reports whether the code can take the step now.
func (w *relayQueueWorld) enabled(call relayQueueCall) bool {
	contended := call.arg == "TRUE"
	switch call.name {
	case "SamplePolicyAdmit":
		return w.pending == 0 && w.dataN < relayQueueMaxData
	case "SamplePolicyRefuse":
		return w.dataN < relayQueueMaxData
	case "EnqueueData":
		return w.pending != 0 && (!contended || len(w.data) == relayQueueDataCap && !w.closed())
	case "EnqueueDisco":
		return w.discoN < relayQueueMaxDisco && (!contended || len(w.disco) == relayQueueDiscoCap && !w.closed())
	case "WriterDequeueDisco":
		return w.held == nil && len(w.disco) > 0
	case "WriterDequeueData":
		return w.held == nil && len(w.data) > 0
	case "RelaySendOK", "RelaySendFail":
		return w.held != nil
	case "Close":
		return !w.closed()
	case "Terminal":
		return w.dataN == relayQueueMaxData && w.discoN == relayQueueMaxDisco && w.pending == 0 &&
			len(w.data) == 0 && len(w.disco) == 0 && w.held == nil
	default:
		return false // ToggleStall: the replay's relay never stalls
	}
}

// offer runs send, which attempts to queue one packet, checks that its results agree with the counters it moved and
// returns those.
func (w *relayQueueWorld) offer(t *testing.T, send func() relayQueueResult) string {
	t.Helper()
	before := relayQueueCount(w.c)
	got := send()
	moved := before.moved(w.c)
	wantErr := "none"
	if strings.HasSuffix(moved, "gave-up") {
		wantErr = "queue-full"
	}
	if queued := strings.HasSuffix(moved, "queued"); got.sent != queued || relayQueueError(got.err) != wantErr {
		t.Fatalf("sendAddr returned sent=%t err=%v and moved %q", got.sent, got.err, moved)
	}
	return moved
}

// attempt is offer while senders wait on full, when it is not nil, and counts the packets they put into it.
func (w *relayQueueWorld) attempt(
	t *testing.T, full chan derpWriteRequest, disco bool, send func() relayQueueResult,
) string {
	t.Helper()
	arrivals := func() int { return 0 }
	if full != nil {
		arrivals = relayQueueContend(full, w.peer, disco)
	}
	moved := w.offer(t, send)
	w.refilled += arrivals()
	return moved
}

func (w *relayQueueWorld) send(p relayQueuePacket) relayQueueResult {
	sent, err := w.c.sendAddr(relayQueueAddr, w.peer, p.payload(), p.disco, false)
	return relayQueueResult{sent, err}
}

// do takes the step and returns its outcome as the model writes it.
func (w *relayQueueWorld) do(t *testing.T, call relayQueueCall) string {
	t.Helper()
	contended := call.arg == "TRUE"
	switch call.name {
	case "SamplePolicyAdmit":
		w.admit = true
		w.dataN++
		w.pending = w.dataN
		go func(p relayQueuePacket) { w.result <- w.send(p) }(relayQueuePacket{id: w.pending})
		select {
		case <-w.asked:
		case got := <-w.result:
			t.Fatalf("a data send did not ask the policy: sent=%t err=%v", got.sent, got.err)
		case <-time.After(relayQueueWait):
			t.Fatal("a data send did not ask the policy")
		}
		w.admit = false
	case "SamplePolicyRefuse":
		w.dataN++
		moved := w.offer(t, func() relayQueueResult { return w.send(relayQueuePacket{id: w.dataN}) })
		w.refused = append(w.refused, w.dataN)
		return strconv.Quote(moved)
	case "EnqueueData":
		var full chan derpWriteRequest
		if contended {
			full = w.data
		}
		relayed, id := w.relayed, w.pending
		moved := w.attempt(t, full, false, func() relayQueueResult {
			w.resume <- struct{}{}
			return <-w.result
		})
		if w.relayed != relayed {
			w.queuedData = append(w.queuedData, id)
		}
		w.pending = 0
		return strconv.Quote(moved)
	case "EnqueueDisco":
		var full chan derpWriteRequest
		if contended {
			full = w.disco
		}
		relayed := w.relayed
		w.discoN++
		moved := w.attempt(t, full, true, func() relayQueueResult {
			return w.send(relayQueuePacket{disco: true, id: w.discoN})
		})
		if w.relayed != relayed {
			t.Fatal("RelayedDataSent was called for a discovery message")
		}
		if strings.HasSuffix(moved, "queued") {
			w.queuedDisco++
		}
		return strconv.Quote(moved)
	case "WriterDequeueDisco":
		w.dequeue(t, w.disco, w.data)
	case "WriterDequeueData":
		w.dequeue(t, w.data, w.disco)
	case "RelaySendOK":
		return w.finish(t, nil)
	case "RelaySendFail":
		return w.finish(t, errors.New("the relay refuses the connection"))
	case "Close":
		_ = w.c.Close()
	case "Terminal":
	default:
		t.Fatalf("no such step: %v", call)
	}
	return `"-"`
}

// dequeue starts the writer on a relay connection not yet made, and waits until it holds the oldest packet of own in
// the send that makes it. The other queue is empty meanwhile, so that the writer's select has one queue to pick.
func (w *relayQueueWorld) dequeue(t *testing.T, own, other chan derpWriteRequest) {
	t.Helper()
	aside := relayQueueDrain(other)
	defer relayQueueFill(other, aside)
	waiting := relayQueueDrain(own)
	relayQueueFill(own, waiting)
	relay := relayQueueClient(w.c)
	relay.StreamDial = w.link.holdDial
	ctx, cancel := context.WithCancel(t.Context())
	wg := syncs.NewWaitGroupChan()
	wg.Add(1)
	go w.c.runDerpWriter(ctx, activeDerp{c: relay, writeCh: w.data, discoCh: w.disco}, wg, syncs.ClosedChan())
	select {
	case <-w.link.dials:
	case <-time.After(relayQueueWait):
		t.Fatal("the writer took nothing")
	}
	if len(own) != len(waiting)-1 {
		t.Fatalf("the writer left %d of %d packets", len(own), len(waiting))
	}
	p := relayQueueDecode(waiting[0].b)
	w.held, w.relay, w.stop, w.done = &p, relay, cancel, wg.DoneChan()
}

// finish lets the held send end with result, waits for the writer to return and reports the kind of packet, once the
// writer's counters and the relay show that result.
func (w *relayQueueWorld) finish(t *testing.T, result error) string {
	t.Helper()
	held := *w.held
	count := func() [3]int64 {
		return [3]int64{
			w.c.metrics.outboundPacketsDERPTotal.Value(), w.c.metrics.outboundPacketsDroppedErrors.Value(),
			metricSendDERPError.Value(),
		}
	}
	before := count()
	var want [3]int64
	switch {
	case result != nil:
		want[2] = 1
		if !held.disco {
			want[1] = 1
		}
	case !held.disco:
		want[0] = 1
	default:
	}
	// The writer is told to stop first, and finds both queues empty, so it takes nothing more.
	w.stop()
	data, disco := relayQueueDrain(w.data), relayQueueDrain(w.disco)
	w.link.answers <- result
	select {
	case <-w.done:
	case <-time.After(relayQueueWait):
		t.Fatal("the writer did not return")
	}
	relayQueueFill(w.data, data)
	relayQueueFill(w.disco, disco)
	after := count()
	for i := range after {
		if after[i]-before[i] != want[i] {
			t.Fatalf("after a send of %v that ended with %v, the writer's counters went from %v to %v",
				held, result, before, after)
		}
	}
	if result == nil {
		if got := w.link.receive(t, w.peer); got != held {
			t.Fatalf("the writer sent %v while it held %v", got, held)
		}
		w.sent++
	}
	_ = w.relay.Close()
	w.held = nil
	return strconv.Quote(held.kind())
}

// state is what the code shows of the model's variables, in the order of its vars and without spaces. The replay's
// relay never stalls.
func (w *relayQueueWorld) state() string {
	queue := func(ch chan derpWriteRequest) string {
		requests := relayQueueDrain(ch)
		relayQueueFill(ch, requests)
		packets := make([]string, 0, len(requests))
		for _, wr := range requests {
			packets = append(packets, relayQueueDecode(wr.b).String())
		}
		return "<<" + strings.Join(packets, ",") + ">>"
	}
	set := func(ids []int) string {
		sorted := slices.Sorted(slices.Values(ids))
		text := make([]string, 0, len(sorted))
		for _, id := range sorted {
			text = append(text, strconv.Itoa(id))
		}
		return "{" + strings.Join(text, ",") + "}"
	}
	held := "<<>>"
	if w.held != nil {
		held = w.held.String()
	}
	return fmt.Sprintf("<<%d,%s,%s,%s,%s,FALSE,%d,%d,%s,%s,%d,%d,%d,%d,%d,%d>>",
		w.pending, queue(w.data), queue(w.disco), held, relayQueueBool(w.closed()), w.dataN, w.discoN,
		set(w.refused), set(w.queuedData), w.queuedDisco, metricSendDERPQueued.Value()-w.queued, w.sent,
		metricSendDERPError.Value()-w.failed, metricSendDERPDropped.Value()-w.evicted, w.refilled)
}

// relayQueueSplit returns the elements of a TLA+ tuple written without spaces.
func relayQueueSplit(tuple string) []string {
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

type relayQueueEdge struct{ outcome, to string }

var relayQueueSearched = regexp.MustCompile(
	`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`,
)

// relayQueueGraph reads TLC's edges, by state and then by step. TLC lays a long tuple out over several lines. Every
// state it generates but the initial one is an edge, so a skipped one is counted.
func relayQueueGraph(t *testing.T, path string) map[string]map[relayQueueCall]relayQueueEdge {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	graph := map[string]map[relayQueueCall]relayQueueEdge{}
	chunks := strings.Split(string(data), `"EDGE",`)[1:]
	for _, chunk := range chunks {
		body, _, ok := strings.Cut(chunk, `"END"`)
		if !ok {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := relayQueueSplit("<<" + strings.TrimSuffix(strings.Join(strings.Fields(body), ""), ",") + ">>")
		if len(parts) != 3 {
			t.Fatalf("cannot read the edge %q", body)
		}
		event := relayQueueSplit(parts[1])
		if len(event) != 3 {
			t.Fatalf("cannot read the event %q", parts[1])
		}
		from, call := parts[0], relayQueueCall{strings.Trim(event[0], `"`), event[1]}
		if graph[from] == nil {
			graph[from] = map[relayQueueCall]relayQueueEdge{}
		}
		if _, twice := graph[from][call]; twice {
			t.Fatalf("state %s has two edges for %v", from, call)
		}
		graph[from][call] = relayQueueEdge{outcome: event[2], to: parts[2]}
	}
	total := relayQueueSearched.FindStringSubmatch(string(data))
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-1 {
		t.Fatalf("printed edges read: %d, TLC generated %s states, 1 of them initial", len(chunks), total[1])
	}
	return graph
}

// relayQueueAudit fails when a type that holds the state of the model has a field the model was not written for.
func relayQueueAudit(t *testing.T) {
	t.Helper()
	for typ, want := range map[reflect.Type][]string{
		reflect.TypeFor[activeDerp]():       {"c", "cancel", "writeCh", "discoCh", "lastWrite", "createTime"},
		reflect.TypeFor[derpWriteRequest](): {"addr", "pubKey", "b", "isDisco"},
	} {
		got := make([]string, 0, typ.NumField())
		for field := range typ.Fields() {
			got = append(got, field.Name)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("field audit: %v has the fields %v, the model was written for %v", typ, got, want)
		}
	}
}

func TestRelayQueuesReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: Shunpike's scripts/verify-formal.sh runs this test")
	}
	relayQueueAudit(t)
	graph := relayQueueGraph(t, path)
	synctest.Test(t, func(t *testing.T) { relayQueueWalk(t, graph) })
}

// relayQueueWalk makes every step of graph on the code, from the state a fresh Conn shows. It runs inside a
// testing/synctest bubble.
func relayQueueWalk(t *testing.T, graph map[string]map[relayQueueCall]relayQueueEdge) {
	t.Helper()
	shared, endShared := newRelayQueueConn(t, &Options{})
	defer endShared()

	// reach returns a world that has taken the steps of prefix. Close cannot be undone, so a run that closes its Conn
	// has one of its own.
	reach := func(prefix []relayQueueCall, next relayQueueCall) *relayQueueWorld {
		var end func()
		c := shared
		if next == relayQueueClose || slices.Contains(prefix, relayQueueClose) {
			c, end = newRelayQueueConn(t, &Options{})
		}
		w := newRelayQueueWorld(t, c, end)
		for _, call := range prefix {
			w.do(t, call)
		}
		return w
	}

	first := reach(nil, relayQueueCall{})
	initial := first.state()
	first.close(t)
	prefix := map[string][]relayQueueCall{initial: nil}
	order := []string{initial}
	edges := 0
	for i := 0; i < len(order); i++ {
		from := order[i]
		at := reach(prefix[from], relayQueueCall{})
		possible := make([]bool, len(relayQueueCalls))
		for n, call := range relayQueueCalls {
			possible[n] = at.enabled(call)
		}
		at.close(t)
		enabled := make([]relayQueueCall, 0, len(relayQueueCalls))
		for n, call := range relayQueueCalls {
			can := possible[n]
			switch _, has := graph[from][call]; {
			case can && !has:
				t.Fatalf("state %s: the model has no edge for %v, which the code can do after %v",
					from, call, prefix[from])
			case has && !can:
				t.Fatalf("state %s: the test cannot drive an edge: after %v the code cannot do %v",
					from, prefix[from], call)
			case can:
				enabled = append(enabled, call)
			default:
			}
		}
		if len(graph[from]) != len(enabled) {
			t.Fatalf("state %s: the test cannot drive an edge: it knows %d of %d", from, len(enabled), len(graph[from]))
		}
		for _, call := range enabled {
			want := graph[from][call]
			w := reach(prefix[from], call)
			outcome, got := w.do(t, call), w.state()
			w.close(t)
			if outcome != want.outcome || got != want.to {
				t.Fatalf("replay mismatch: after %v, %v gives %s %s, the model %s %s",
					prefix[from], call, outcome, got, want.outcome, want.to)
			}
			edges++
			if _, seen := prefix[got]; !seen {
				prefix[got] = append(slices.Clone(prefix[from]), call)
				order = append(order, got)
			}
		}
	}
	if len(order) != len(graph) {
		t.Fatalf("the model has %d states, the steps reach %d", len(graph), len(order))
	}
	t.Logf("replay: states=%d edges=%d", len(order), edges)
}
