// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

// The model formal/signaling_stream in the shunpike repository states what a
// Client with StreamDial does from dial to close. TestFormalStreamReplay takes
// a Client through every state of that model and makes every call there, and
// TestFormalStreamTraces records a run against a real DERP server for the model
// to accept. The model's check script sets the variables both tests read.
// TestConnectFailsAfterWatchdog needs none: it ends a connect's context as the
// handshake finishes.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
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
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	formalURL = "https://signal.invalid/derp"
	// formalDeadline is longer than connectLocked gives one attempt.
	formalDeadline = 11 * time.Second
	// formalMaxOld is the model's MaxOld.
	formalMaxOld = 1
	// formalInitialStates counts the model's initial states.
	formalInitialStates = 2
	// formalEdgeValues and formalEventValues count the values in one printed
	// edge and in its event.
	formalEdgeValues  = 9
	formalEventValues = 3
	// formalTraceWait bounds each wait of the recorded run, on its synctest
	// clock, and a replay's wait for Close, on the real one.
	formalTraceWait = 30 * time.Second
	formalDirMode   = 0o700
	formalFileMode  = 0o600
)

// formalCall is one step of the model as a test makes it.
type formalCall struct{ name, arg string }

var formalAlphabet = []formalCall{
	{"Connect", "-"},
	{"DialOK", "-"},
	{"DialError", "-"},
	{"ServerKey", "-"},
	{"BadGreeting", "-"},
	{"Deadline", "-"},
	{"CallerCancel", "-"},
	{"CloseLands", "cur"},
	{"CloseLands", "old"},
	{"ReadFails", "-"},
	{"CloseClient", "-"},
}

// formalStream is a signaling stream whose peer is the test. A Close is
// recorded and takes effect only when the test ends the stream.
type formalStream struct {
	greeting   chan []byte
	ended      chan struct{}
	end        func()
	closes     atomic.Int32
	endOnClose atomic.Bool
	unread     []byte
}

func newFormalStream() *formalStream {
	ended := make(chan struct{})
	return &formalStream{
		greeting: make(chan []byte, 1),
		ended:    ended,
		end:      sync.OnceFunc(func() { close(ended) }),
	}
}

func (s *formalStream) isEnded() bool {
	select {
	case <-s.ended:
		return true
	default:
		return false
	}
}

func (s *formalStream) Read(p []byte) (int, error) {
	if s.isEnded() {
		return 0, io.ErrClosedPipe
	}
	if len(s.unread) == 0 {
		select {
		case s.unread = <-s.greeting:
		case <-s.ended:
			return 0, io.ErrClosedPipe
		}
	}
	n := copy(p, s.unread)
	s.unread = s.unread[n:]
	return n, nil
}

func (s *formalStream) Write(p []byte) (int, error) {
	if s.isEnded() {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func (s *formalStream) Close() error {
	s.closes.Add(1)
	if s.endOnClose.Load() {
		s.end()
	}
	return nil
}

func (*formalStream) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1"))
}

func (s *formalStream) RemoteAddr() net.Addr           { return s.LocalAddr() }
func (*formalStream) SetDeadline(time.Time) error      { return nil }
func (*formalStream) SetReadDeadline(time.Time) error  { return nil }
func (*formalStream) SetWriteDeadline(time.Time) error { return nil }

// formalDial is a StreamDial call that the test has not answered.
type formalDial struct {
	done   <-chan struct{}
	err    func() error
	answer chan *formalStream // nil refuses the dial
	honor  chan struct{}      // closed: return when the context ends
}

// formalRig drives one Client inside a synctest bubble.
type formalRig struct {
	client  *Client
	dialing *formalDial
	attempt func() error // Err of the latest attempt's context
	result  chan error   // the latest Connect, nil when none runs
	cancel  context.CancelFunc
	cancels []context.CancelFunc
	current *formalStream
	earlier []*formalStream
	verdict string // how the latest attempt failed, "" after a success
	// stuck closes when the replay has had formalTraceWait of real time. It is
	// made outside the bubble: a Close waiting for a lock stops the fake clock.
	stuck <-chan struct{}
}

func newFormalRig(t *testing.T) *formalRig {
	t.Helper()
	c, err := NewClient(key.NewNode(), formalURL, logger.Discard, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	rig := &formalRig{client: c}
	c.StreamDial = rig.dial
	return rig
}

func (rig *formalRig) dial(ctx context.Context, _ string) (net.Conn, error) {
	call := &formalDial{
		done:   ctx.Done(),
		err:    ctx.Err,
		answer: make(chan *formalStream, 1),
		honor:  make(chan struct{}),
	}
	rig.attempt = ctx.Err
	rig.dialing = call
	select {
	case s := <-call.answer:
		if s == nil {
			return nil, errors.New("dial refused")
		}
		return s, nil
	case <-call.honor:
		<-call.done
		return nil, call.err()
	}
}

func formalVerdict(err error) string {
	switch {
	case err == nil:
		return ""
	case strings.Contains(err.Error(), context.Canceled.Error()),
		strings.Contains(err.Error(), context.DeadlineExceeded.Error()):
		return "canceled"
	default:
		return "failed"
	}
}

// collect takes the result of a Connect that has returned.
func (rig *formalRig) collect() {
	if rig.result == nil {
		return
	}
	select {
	case err := <-rig.result:
		rig.result = nil
		rig.verdict = formalVerdict(err)
	default:
	}
}

func (rig *formalRig) running() bool     { return rig.result != nil }
func (rig *formalRig) handshaking() bool { return rig.running() && rig.dialing == nil }
func (rig *formalRig) isClosed() bool    { return rig.client.ctx.Err() != nil }
func (rig *formalRig) connected() bool   { return !rig.running() && rig.client.client != nil }
func (rig *formalRig) live() bool        { return rig.running() && rig.attempt() == nil }
func (rig *formalRig) curPending() bool  { return formalPending(rig.current) }
func formalPending(s *formalStream) bool { return s != nil && !s.isEnded() && s.closes.Load() > 0 }

func (rig *formalRig) oldPending() (n int) {
	for _, s := range rig.earlier {
		if !s.isEnded() {
			n++
		}
	}
	return n
}

// observe reports the client in the model's words. The model's dog is not
// observable: it shows only in whether a stream was closed.
func (rig *formalRig) observe(t *testing.T) string {
	t.Helper()
	state := map[string]any{"why": rig.why(), "closed": "no"}
	switch {
	case rig.handshaking():
		state["dial"] = "handshaking"
	case rig.running():
		state["dial"] = "dialing"
	case rig.connected():
		state["dial"] = "connected"
	case rig.verdict != "":
		state["dial"] = rig.verdict
	default:
		state["dial"] = "idle"
	}
	switch s := rig.current; {
	case s == nil:
		state["cur"] = "none"
	case s.isEnded():
		state["cur"] = "closed"
	case s.closes.Load() > 0:
		state["cur"] = "closing"
	default:
		state["cur"] = "open"
	}
	for _, s := range rig.earlier {
		if !s.isEnded() && s.closes.Load() == 0 {
			t.Fatal("an earlier stream was left open")
		}
	}
	state["old"] = strconv.Itoa(rig.oldPending())
	if rig.isClosed() {
		state["closed"] = "yes"
	}
	switch st := rig.client.atomicState.Load(); {
	case st.Closed:
		state["report"] = "closed"
	case st.Connecting:
		state["report"] = "connecting"
	case st.Connected:
		state["report"] = "connected"
	default:
		state["report"] = "none"
	}
	rig.audit(t)
	return fmt.Sprint(state)
}

// why names what ended the context of the attempt in flight, "live" when
// nothing did or none is in flight.
func (rig *formalRig) why() string {
	var err error
	if rig.running() {
		err = rig.attempt()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case err != nil:
		return "canceled"
	default:
		return "live"
	}
}

// formalAuditFields classifies every field of Client, so that two states the
// model treats as one cannot differ in something no test looks at.
func formalAuditFields(t *testing.T) {
	t.Helper()
	fields := []string{
		// Read by observe and audit.
		"ctx", "atomicState", "closed", "netConn", "client",
		// Set before first use and constant afterwards.
		"StreamDial", "TLSConfig", "HealthTracker", "DNSCache", "MeshKey", "IsProber", "AppName",
		"WatchConnectionChanges", "BaseContext", "privateKey", "logf", "netMon", "dialer", "url", "getRegion",
		"clock",
		// Cancels ctx; guards the fields above.
		"cancelCtx", "mu",
		// Read by dialing without StreamDial.
		"addrFamSelAtomic", "tlsState", "websocket",
		// Pings and the preferred mark, which no step makes.
		"preferred", "canAckPings", "pingOut",
		// Records of earlier handshakes that no step reads.
		"started", "connGen", "serverPubKey",
	}
	for field := range reflect.TypeFor[Client]().Fields() {
		if !slices.Contains(fields, field.Name) {
			t.Fatalf("field audit: Client.%s is not classified", field.Name)
		}
	}
}

// audit checks the fields that observe derives its answer from.
func (rig *formalRig) audit(t *testing.T) {
	t.Helper()
	if rig.running() {
		return
	}
	c := rig.client
	if c.closed != rig.isClosed() {
		t.Fatalf("closed is %v, its context ended: %v", c.closed, rig.isClosed())
	}
	if c.client == nil && c.netConn != nil {
		t.Fatal("a stream is kept without a DERP client")
	}
	if c.client != nil && c.netConn != io.Closer(rig.current) {
		t.Fatal("the connection is not on the latest stream")
	}
}

// formalGreeting is the server's first frame with payload, which a server key
// follows the magic number in, or nothing valid at all.
func formalGreeting(t *testing.T, payload []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := derp.WriteFrame(bufio.NewWriter(&out), derp.FrameServerKey, payload); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// step makes one call and returns its outcome in the model's words. A call that
// the client's state does not allow is not made and returns "no".
func (rig *formalRig) step(t *testing.T, call formalCall) string {
	t.Helper()
	switch call.name {
	case "Connect":
		return rig.connect(t)
	case "DialOK":
		return rig.answerDial(newFormalStream())
	case "DialError":
		return rig.answerDial(nil)
	case "ServerKey":
		return rig.greet(t, key.NewNode().Public().AppendTo([]byte(derp.Magic)))
	case "BadGreeting":
		return rig.greet(t, make([]byte, len(derp.Magic)+derp.KeyLen))
	case "Deadline":
		return rig.endContext(func() { time.Sleep(formalDeadline) })
	case "CallerCancel":
		return rig.endContext(func() {
			if rig.cancel != nil {
				rig.cancel()
			}
		})
	case "CloseLands":
		return rig.closeLands(call.arg)
	case "ReadFails":
		return rig.readFails(t)
	case "CloseClient":
		return rig.closeClient(t)
	}
	t.Fatalf("cannot drive %s", call.name)
	return ""
}

func (rig *formalRig) connect(t *testing.T) string {
	t.Helper()
	if rig.running() {
		return "no"
	}
	if !rig.isClosed() && !rig.connected() && rig.curPending() && rig.oldPending() == formalMaxOld {
		return "bound"
	}
	ctx, cancel := context.WithCancel(t.Context())
	rig.cancels = append(rig.cancels, cancel)
	result := make(chan error, 1)
	go func() { result <- rig.client.Connect(ctx) }()
	synctest.Wait()
	if rig.dialing != nil {
		if rig.current != nil {
			rig.earlier = append(rig.earlier, rig.current)
		}
		rig.current, rig.result, rig.cancel = nil, result, cancel
		return "dials"
	}
	err := <-result
	if errors.Is(err, ErrClientClosed) {
		return "closed"
	}
	if err != nil {
		t.Fatalf("Connect without a dial: %v", err)
	}
	return "kept"
}

// answerDial answers the pending StreamDial call with s, or refuses it when s
// is nil.
func (rig *formalRig) answerDial(s *formalStream) string {
	if rig.dialing == nil {
		return "no"
	}
	if s != nil {
		rig.current = s
	}
	rig.dialing.answer <- s
	rig.dialing = nil
	synctest.Wait()
	rig.collect()
	if s != nil {
		return "handshakes"
	}
	return rig.verdict
}

func (rig *formalRig) greet(t *testing.T, payload []byte) string {
	t.Helper()
	if !rig.handshaking() {
		return "no"
	}
	rig.current.greeting <- formalGreeting(t, payload)
	synctest.Wait()
	rig.collect()
	switch {
	case rig.running():
		return "waits"
	case rig.verdict == "":
		return "ok"
	}
	return rig.verdict
}

// endContext ends a context and reports whether that ended the attempt's.
func (rig *formalRig) endContext(end func()) string {
	live := rig.live()
	end()
	synctest.Wait()
	rig.collect()
	if live && rig.running() && rig.attempt() != nil {
		return "ends"
	}
	return "nothing"
}

func (rig *formalRig) closeLands(which string) string {
	if which == "old" {
		for _, s := range rig.earlier {
			if formalPending(s) {
				s.end()
				return "lands"
			}
		}
		return "no"
	}
	if !rig.curPending() {
		return "no"
	}
	handshaking := rig.handshaking()
	rig.current.end()
	synctest.Wait()
	rig.collect()
	if handshaking && !rig.running() {
		return "fails"
	}
	return "lands"
}

// readFails has the server end the stream and reads until that shows.
func (rig *formalRig) readFails(t *testing.T) string {
	t.Helper()
	if !rig.connected() {
		return "no"
	}
	if rig.isClosed() {
		if _, err := rig.client.Recv(); !errors.Is(err, ErrClientClosed) {
			t.Fatalf("Recv on a closed client: %v", err)
		}
		return "closed"
	}
	rig.current.end()
	if _, err := rig.client.Recv(); err == nil || rig.client.client != nil {
		return "kept"
	}
	return "lost"
}

// closeClient closes the client. With an attempt in flight, Close alone ends it:
// Close takes the lock the attempt holds, so one that does not cancel the
// attempt first never returns.
func (rig *formalRig) closeClient(t *testing.T) string {
	t.Helper()
	if rig.isClosed() {
		if err := rig.client.Close(); !errors.Is(err, ErrClientClosed) {
			t.Fatalf("second Close: %v", err)
		}
		return "closed"
	}
	if rig.running() {
		switch {
		case rig.dialing != nil:
			// This StreamDial returns when its context ends.
			close(rig.dialing.honor)
			rig.dialing = nil
		case rig.curPending():
			// The stream's Close was called already, and lands.
			rig.current.end()
		default:
			rig.current.endOnClose.Store(true)
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- rig.client.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-rig.stuck:
		// Lets the attempt end, so that teardown can.
		if rig.cancel != nil {
			rig.cancel()
		}
		t.Fatal("Close is still waiting for the attempt in flight")
	}
	synctest.Wait()
	rig.collect()
	if rig.running() {
		t.Fatal("the attempt is still running after Close returned")
	}
	return "closes"
}

func (rig *formalRig) teardown() {
	if rig.dialing != nil {
		rig.dialing.answer <- nil
	}
	for _, s := range append(rig.earlier, rig.current) {
		if s != nil {
			s.end()
		}
	}
	synctest.Wait()
	// A second Close reports ErrClientClosed, which is no failure here.
	_ = rig.client.Close()
	for _, cancel := range rig.cancels {
		cancel()
	}
	synctest.Wait()
}

var formalTokens = regexp.MustCompile(`"[^"]*"|<<|>>|\|->|[\[\],]|\w+`)

// formalValue reads one value as TLC prints it: a string, a number, a tuple or
// a record. Strings and numbers both come back as strings.
func formalValue(in []string) (value any, rest []string, err error) {
	if len(in) == 0 {
		return nil, nil, errors.New("a value is cut off")
	}
	head, tokens := in[0], in[1:]
	switch head {
	case "<<":
		tuple := []any{}
		for len(tokens) > 0 && tokens[0] != ">>" {
			if tokens[0] == "," {
				tokens = tokens[1:]
				continue
			}
			var v any
			if v, tokens, err = formalValue(tokens); err != nil {
				return nil, nil, err
			}
			tuple = append(tuple, v)
		}
		if len(tokens) == 0 {
			return nil, nil, errors.New("a tuple is cut off")
		}
		return tuple, tokens[1:], nil
	case "[":
		record := map[string]any{}
		for len(tokens) > 2 && tokens[0] != "]" {
			if tokens[0] == "," {
				tokens = tokens[1:]
				continue
			}
			name := tokens[0]
			if tokens[1] != "|->" {
				return nil, nil, fmt.Errorf("no |-> after %q", name)
			}
			if record[name], tokens, err = formalValue(tokens[2:]); err != nil {
				return nil, nil, err
			}
		}
		if len(tokens) == 0 || tokens[0] != "]" {
			return nil, nil, errors.New("a record is cut off")
		}
		return record, tokens[1:], nil
	case ">>", "]", ",", "|->":
		return nil, nil, fmt.Errorf("unexpected %q", head)
	}
	return strings.Trim(head, `"`), tokens, nil
}

// formalEdge is one step of the connect side as TLC printed it. from and to
// name whole model states; seen is to without what observe cannot see.
type formalEdge struct {
	from          string
	call          formalCall
	out, to, seen string
}

var (
	formalEdgeText  = regexp.MustCompile(`(?s)<<\s*"EDGE",.*?"END"\s*>>`)
	formalStatesRow = regexp.MustCompile(`(\d+) states generated, \d+ distinct states found, 0 states left on queue\.`)
)

// formalGraph reads the connect side's edges from TLC's output, by state and
// call. It fails unless it reads every step TLC generated.
func formalGraph(t *testing.T, path string) map[string]map[formalCall]formalEdge {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	row := formalStatesRow.FindStringSubmatch(text)
	if row == nil {
		t.Fatal("TLC's output has no count of the states it generated")
	}
	generated, err := strconv.Atoi(row[1])
	if err != nil {
		t.Fatal(err)
	}
	printed := formalEdgeText.FindAllString(text, -1)
	if len(printed) != strings.Count(text, `"EDGE"`) || len(printed) != generated-formalInitialStates {
		t.Fatalf("printed edges read: %d, TLC generated %d", len(printed), generated-formalInitialStates)
	}
	graph := map[string]map[formalCall]formalEdge{}
	for _, one := range printed {
		edge, ok := formalReadEdge(t, one)
		if !ok {
			continue
		}
		if !slices.Contains(formalAlphabet, edge.call) {
			t.Fatalf("an edge for %v, which this test cannot drive", edge.call)
		}
		if graph[edge.from] == nil {
			graph[edge.from] = map[formalCall]formalEdge{}
		}
		if _, twice := graph[edge.from][edge.call]; twice {
			t.Fatalf("two edges for %v from %s", edge.call, edge.from)
		}
		graph[edge.from][edge.call] = edge
	}
	return graph
}

// formalReadEdge reads one edge. ok is false for an edge of the read side.
func formalReadEdge(t *testing.T, one string) (edge formalEdge, ok bool) {
	t.Helper()
	value, rest, err := formalValue(formalTokens.FindAllString(one, -1))
	if err != nil {
		t.Fatalf("edge %s: %v", one, err)
	}
	v, isTuple := value.([]any)
	if !isTuple || len(rest) != 0 || len(v) != formalEdgeValues {
		t.Fatalf("cannot read the edge %s", one)
	}
	if v[1] != "dial" {
		return formalEdge{}, false
	}
	before, okBefore := v[2].(map[string]any)
	event, okEvent := v[4].([]any)
	after, okAfter := v[6].(map[string]any)
	if !okBefore || !okEvent || !okAfter || len(event) != formalEventValues {
		t.Fatalf("cannot read the edge %s", one)
	}
	seen := maps.Clone(after)
	delete(seen, "dog")
	return formalEdge{
		from: fmt.Sprint(before),
		call: formalCall{fmt.Sprint(event[0]), fmt.Sprint(event[1])},
		out:  fmt.Sprint(event[2]),
		to:   fmt.Sprint(after),
		seen: fmt.Sprint(seen),
	}, true
}

// formalReplay takes a new client along path and then makes the last call,
// comparing each step with the model's.
func formalReplay(t *testing.T, graph map[string]map[formalCall]formalEdge, start string, path []formalCall) {
	t.Helper()
	stuck := make(chan struct{})
	bound := time.AfterFunc(formalTraceWait, func() { close(stuck) })
	defer bound.Stop()
	synctest.Test(t, func(t *testing.T) {
		rig := newFormalRig(t)
		defer rig.teardown()
		rig.stuck = stuck
		state := start
		for i, call := range path {
			edge := graph[state][call]
			out := rig.step(t, call)
			if got := rig.observe(t); out != edge.out || got != edge.seen {
				t.Fatalf("after %v, %v:\ncode  %q %s\nmodel %q %s", path[:i], call, out, got, edge.out, edge.seen)
			}
			state = edge.to
		}
	})
	// One path that fails ends the replay: the others may fail as slowly.
	if t.Failed() {
		t.FailNow()
	}
}

func TestFormalStreamReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: the model's check script sets it")
	}
	formalAuditFields(t)
	graph := formalGraph(t, path)
	start := fmt.Sprint(map[string]any{
		"dial": "idle", "why": "live", "dog": "off", "cur": "none", "old": "0", "closed": "no", "report": "none",
	})
	paths := map[string][]formalCall{start: nil}
	for queue := []string{start}; len(queue) > 0; queue = queue[1:] {
		state := queue[0]
		for _, call := range formalAlphabet {
			edge, ok := graph[state][call]
			if !ok {
				t.Fatalf("no edge for %s %s from %s", call.name, call.arg, state)
			}
			next := append(slices.Clip(paths[state]), call)
			formalReplay(t, graph, start, next)
			if _, seen := paths[edge.to]; !seen {
				paths[edge.to] = next
				queue = append(queue, edge.to)
			}
		}
	}
	if len(paths) != len(graph) {
		t.Fatalf("calls reach %d states, the printed edges have %d", len(paths), len(graph))
	}
	t.Logf("%d states, %d calls each", len(paths), len(formalAlphabet))
}

// formalHeld is a real stream whose Close takes effect when the test says so.
type formalHeld struct {
	net.Conn

	closing     chan struct{} // closed at the first Close
	markClosing func()
	lands       chan struct{}
	land        func() // closes lands
}

func newFormalHeld(c net.Conn) *formalHeld {
	closing, lands := make(chan struct{}), make(chan struct{})
	return &formalHeld{
		Conn:        c,
		closing:     closing,
		markClosing: sync.OnceFunc(func() { close(closing) }),
		lands:       lands,
		land:        sync.OnceFunc(func() { close(lands) }),
	}
}

func (h *formalHeld) Close() error {
	h.markClosing()
	go func() {
		<-h.lands
		// The run observes the effect on the client, not this error.
		_ = h.Conn.Close()
	}()
	return nil
}

func formalAwait[T any](t *testing.T, ch <-chan T, what string) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-time.After(formalTraceWait):
		t.Fatalf("no %s within %v", what, formalTraceWait)
	}
	return v
}

// formalRun records a Client against a real DERP server.
type formalRun struct {
	t      *testing.T
	client *Client
	server *derpserver.Server
	dials  chan chan net.Conn // each StreamDial call asks for its stream
	result chan error
	cancel context.CancelFunc
	stream *formalHeld
	peer   net.Conn
	events []string
}

func (r *formalRun) record(name, arg, out string) {
	r.events = append(r.events, fmt.Sprintf("<<%q, %q, %q>>", name, arg, out))
}

func (r *formalRun) dial(context.Context, string) (net.Conn, error) {
	answer := make(chan net.Conn, 1)
	r.dials <- answer
	if c := <-answer; c != nil {
		return c, nil
	}
	return nil, errors.New("dial refused")
}

// connect starts a Connect and returns the dial it makes.
func (r *formalRun) connect() chan net.Conn {
	r.t.Helper()
	ctx, cancel := context.WithCancel(r.t.Context())
	r.t.Cleanup(cancel)
	r.cancel = cancel
	result := make(chan error, 1)
	r.result = result
	go func() { result <- r.client.Connect(ctx) }()
	answer := formalAwait(r.t, r.dials, "StreamDial call")
	r.record("Connect", "-", "dials")
	return answer
}

// open answers a dial with a stream and returns the server's end of it.
func (r *formalRun) open(answer chan net.Conn) net.Conn {
	client, peer := net.Pipe()
	r.stream, r.peer = newFormalHeld(client), peer
	r.t.Cleanup(func() { _ = peer.Close() })
	r.t.Cleanup(func() { _ = client.Close() })
	// A run that fails leaves no Close waiting in the bubble.
	r.t.Cleanup(r.stream.land)
	answer <- r.stream
	r.record("DialOK", "-", "handshakes")
	return peer
}

func (r *formalRun) serve(peer net.Conn) {
	brw := bufio.NewReadWriter(bufio.NewReader(peer), bufio.NewWriter(peer))
	go r.server.Accept(context.WithoutCancel(r.t.Context()), peer, brw, "127.0.0.1:1")
}

// failed waits for the Connect in flight to fail.
func (r *formalRun) failed() error {
	r.t.Helper()
	err := formalAwait(r.t, r.result, "result of Connect")
	if err == nil {
		r.t.Fatal("Connect succeeded")
	}
	return err
}

func (r *formalRun) succeeded() {
	r.t.Helper()
	if err := formalAwait(r.t, r.result, "result of Connect"); err != nil {
		r.t.Fatal(err)
	}
	r.record("ServerKey", "-", "ok")
}

// closing waits for the Close of the latest stream.
func (r *formalRun) closing() {
	r.t.Helper()
	formalAwait(r.t, r.stream.closing, "Close of the stream")
}

func (r *formalRun) land(stream *formalHeld, which, out string) {
	stream.land()
	r.record("CloseLands", which, out)
}

func (r *formalRun) connectAndLose() {
	r.serve(r.open(r.connect()))
	r.succeeded()
	// A context that ends after connect returned closes nothing. The wait lets
	// a watchdog that is still armed call Close.
	r.cancel()
	synctest.Wait()
	select {
	case <-r.stream.closing:
		r.record("CallerCancel", "-", "ends")
	default:
		r.record("CallerCancel", "-", "nothing")
	}
	if err := r.peer.Close(); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.client.Recv(); err == nil {
		r.t.Fatal("Recv on a stream the server ended succeeded")
	}
	r.closing()
	r.stream.land()
	r.record("ReadFails", "-", "lost")
}

// connectBadly has one server send a wrong greeting and dials again before
// that stream's Close has landed.
func (r *formalRun) connectBadly() {
	peer := r.open(r.connect())
	payload := make([]byte, len(derp.Magic)+derp.KeyLen)
	if err := derp.WriteFrame(bufio.NewWriter(peer), derp.FrameServerKey, payload); err != nil {
		r.t.Fatal(err)
	}
	r.record("BadGreeting", "-", formalVerdict(r.failed()))
	r.closing()
	old := r.stream
	answer := r.connect()
	answer <- nil
	r.record("DialError", "-", formalVerdict(r.failed()))
	r.land(old, "old", "lands")
}

// connectHung dials a server that says nothing and ends the attempt with end.
func (r *formalRun) connectHung(name string, end func()) {
	r.open(r.connect())
	end()
	r.closing()
	r.record(name, "-", "ends")
	r.land(r.stream, "cur", "fails")
	if got := formalVerdict(r.failed()); got != "canceled" {
		r.t.Fatalf("a hung handshake ended as %q", got)
	}
}

func (r *formalRun) connectAndClose() {
	r.serve(r.open(r.connect()))
	r.succeeded()
	if err := r.client.Close(); err != nil {
		r.t.Fatal(err)
	}
	r.closing()
	r.record("CloseClient", "-", "closes")
	r.land(r.stream, "cur", "lands")
	if err := r.client.Connect(r.t.Context()); !errors.Is(err, ErrClientClosed) {
		r.t.Fatalf("Connect on a closed client: %v", err)
	}
	r.record("Connect", "-", "closed")
}

func TestFormalStreamTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: the model's check script sets it")
	}
	// A synctest bubble lets the run wait for every goroutine to have had its
	// turn, and passes the attempt's own 10 s at once.
	synctest.Test(t, func(t *testing.T) { formalRecord(t, dir) })
}

// formalRecord makes the recorded run and writes it under dir.
func formalRecord(t *testing.T, dir string) {
	t.Helper()
	client, err := NewClient(key.NewNode(), formalURL, logger.Discard, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	server := derpserver.New(key.NewNode(), logger.Discard)
	// Registered first, so they run after the streams are closed.
	t.Cleanup(func() { _ = server.Close() })
	t.Cleanup(func() { _ = client.Close() })
	r := &formalRun{t: t, client: client, server: server, dials: make(chan chan net.Conn)}
	client.StreamDial = r.dial

	r.connectAndLose()
	r.connectBadly()
	r.connectHung("CallerCancel", func() { r.cancel() })
	r.connectHung("Deadline", func() {}) // the attempt's own 10 s
	r.connectAndClose()

	out := filepath.Join(dir, "TraceDial")
	if err = os.MkdirAll(out, formalDirMode); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n  " + strings.Join(r.events, ",\n  ") + "\n>>\n====\n"
	if err = os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), formalFileMode); err != nil {
		t.Fatal(err)
	}
}

// lateCancelStream ends the Connect call's context from inside the write of the
// client info frame, the handshake's last step, and returns from that write only
// after the watchdog has closed the stream.
type lateCancelStream struct {
	net.Conn

	t          *testing.T
	cancel     context.CancelFunc
	closed     chan struct{}
	markClosed func()
}

func newLateCancelStream(t *testing.T, conn net.Conn, cancel context.CancelFunc) *lateCancelStream {
	t.Helper()
	closed := make(chan struct{})
	return &lateCancelStream{
		Conn:       conn,
		t:          t,
		cancel:     cancel,
		closed:     closed,
		markClosed: sync.OnceFunc(func() { close(closed) }),
	}
}

func (s *lateCancelStream) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	if err != nil {
		return n, fmt.Errorf("write: %w", err)
	}
	if len(p) > 0 && derp.FrameType(p[0]) == derp.FrameClientInfo {
		s.cancel()
		select {
		case <-s.closed:
		case <-time.After(formalTraceWait):
			s.t.Error("the watchdog did not close the stream")
		}
	}
	return n, nil
}

func (s *lateCancelStream) Close() error {
	s.markClosed()
	if err := s.Conn.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}

// newLateCancelRig makes a DERP server and a client for serverURL.
func newLateCancelRig(t *testing.T, serverURL func(*derpserver.Server) string) (*derpserver.Server, *Client) {
	t.Helper()
	server := derpserver.New(key.NewNode(), logger.Discard)
	// Cleanups run last first: the client, what serves the URL, then the server.
	t.Cleanup(func() { _ = server.Close() })
	client, err := NewClient(key.NewNode(), serverURL(server), logger.Discard, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return server, client
}

func connectFailsCanceled(ctx context.Context, t *testing.T, client *Client) {
	t.Helper()
	err := client.Connect(ctx)
	if err == nil || !strings.Contains(err.Error(), context.Canceled.Error()) {
		t.Fatalf("Connect = %v after the watchdog closed the connection, want a canceled attempt", err)
	}
	if client.client != nil || client.netConn != nil {
		t.Fatal("the client kept the closed connection")
	}
}

// A connect whose watchdog has closed the connection fails, on a signaling
// stream and on a TCP connection alike.
func TestConnectFailsAfterWatchdog(t *testing.T) {
	t.Run("stream", func(t *testing.T) {
		server, client := newLateCancelRig(t, func(*derpserver.Server) string { return formalURL })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client.StreamDial = func(dialCtx context.Context, _ string) (net.Conn, error) {
			conn, peer := net.Pipe()
			t.Cleanup(func() { _ = peer.Close() })
			brw := bufio.NewReadWriter(bufio.NewReader(peer), bufio.NewWriter(peer))
			go server.Accept(context.WithoutCancel(dialCtx), peer, brw, "127.0.0.1:1")
			return newLateCancelStream(t, conn, cancel), nil
		}
		connectFailsCanceled(ctx, t, client)
	})
	t.Run("url", func(t *testing.T) {
		_, client := newLateCancelRig(t, func(server *derpserver.Server) string {
			web := httptest.NewServer(derpserver.Handler(server))
			t.Cleanup(web.Close)
			return web.URL + "/derp"
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client.SetURLDialer(func(dialCtx context.Context, network, address string) (net.Conn, error) {
			var dialer net.Dialer
			conn, err := dialer.DialContext(dialCtx, network, address)
			if err != nil {
				return nil, fmt.Errorf("dial: %w", err)
			}
			return newLateCancelStream(t, conn, cancel), nil
		})
		connectFailsCanceled(ctx, t, client)
	})
}
