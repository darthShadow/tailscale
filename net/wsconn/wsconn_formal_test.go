// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wsconn

// The model formal/signaling_stream in the shunpike repository states what a
// reader and a closer of this net.Conn see. The closer drops the WebSocket with
// CloseNow, as the Close of a signaling stream does, not with the conn's Close.
// TestFormalReadReplay takes a conn through every state of that model and makes
// every call there, and
// TestFormalReadTraces records a run between two WebSocket peers for the model
// to accept. The model's check script sets the variables both tests read. One
// more test, which needs no variable, holds that Read and Write mark themselves
// in progress before they read their deadlines.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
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

	"github.com/coder/websocket"
)

const (
	// formalDeadline is how far ahead the test sets a read deadline.
	formalDeadline = time.Second
	// formalInitialStates counts the model's initial states.
	formalInitialStates = 2
	// formalEdgeValues and formalEventValues count the values in one printed
	// edge and in its event.
	formalEdgeValues  = 9
	formalEventValues = 3
	// formalHalf is how much of its announced 100 bytes formalHalfText carries.
	formalHalf   = 50
	formalBuffer = 64
	// formalTraceWait bounds each wait of the recorded run.
	formalTraceWait = 30 * time.Second
	formalDirMode   = 0o700
	formalFileMode  = 0o600
)

// The peer's frames, each masked with a zero key: a 4-byte binary message, part
// of a 100-byte text message, and a normal closure.
var (
	formalMessage  = []byte{0x82, 0x84, 0, 0, 0, 0, 'd', 'a', 't', 'a'}
	formalHalfText = append([]byte{0x81, 0xe4, 0, 0, 0, 0}, make([]byte, formalHalf)...)
	formalGoodbye  = []byte{0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8}
)

var formalAlphabet = []string{
	"Read", "PeerMessage", "PeerHalfWrong", "PeerClose", "PeerDrop", "ReadDeadline", "CloseConn",
}

// formalPipe is the transport under a WebSocket whose peer is the test. Its
// reads wait on channels, so that a synctest bubble sees them as blocked.
type formalPipe struct {
	mu     sync.Mutex
	buf    []byte
	fed    chan struct{}
	ended  chan struct{}
	end    func()
	parked chan struct{} // if not nil, told that a read is about to wait
}

func newFormalPipe() *formalPipe {
	ended := make(chan struct{})
	return &formalPipe{fed: make(chan struct{}, 1), ended: ended, end: sync.OnceFunc(func() { close(ended) })}
}

func (p *formalPipe) isEnded() bool {
	select {
	case <-p.ended:
		return true
	default:
		return false
	}
}

func (p *formalPipe) feed(b []byte) {
	p.mu.Lock()
	p.buf = append(p.buf, b...)
	p.mu.Unlock()
	select {
	case p.fed <- struct{}{}:
	default:
	}
}

func (p *formalPipe) Read(b []byte) (int, error) {
	for !p.isEnded() {
		p.mu.Lock()
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		p.mu.Unlock()
		if n > 0 {
			return n, nil
		}
		select {
		case p.parked <- struct{}{}:
		default:
		}
		select {
		case <-p.fed:
		case <-p.ended:
		}
	}
	return 0, io.EOF
}

func (p *formalPipe) Write(b []byte) (int, error) {
	if p.isEnded() {
		return 0, io.ErrClosedPipe
	}
	return len(b), nil
}

func (p *formalPipe) Close() error {
	p.end()
	return nil
}

func (*formalPipe) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*formalPipe) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*formalPipe) SetDeadline(time.Time) error      { return nil }
func (*formalPipe) SetReadDeadline(time.Time) error  { return nil }
func (*formalPipe) SetWriteDeadline(time.Time) error { return nil }

// pump feeds what conn receives into the pipe until conn fails.
func (p *formalPipe) pump(conn net.Conn) {
	buf := make([]byte, formalBuffer)
	for {
		n, err := conn.Read(buf)
		p.feed(buf[:n])
		if err != nil {
			p.end()
			return
		}
	}
}

// formalFed is a TCP connection whose reads go through a formalPipe, so that the
// recorded run sees when a Read waits for the peer.
type formalFed struct {
	net.Conn

	pipe *formalPipe
}

func (c formalFed) Read(b []byte) (int, error) { return c.pipe.Read(b) }

func (c formalFed) Close() error {
	c.pipe.end()
	if err := c.Conn.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}

// formalFeeder hands websocket.Accept the request's connection as a formalFed.
type formalFeeder struct {
	http.ResponseWriter

	pipe *formalPipe
}

func (f formalFeeder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(f.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, fmt.Errorf("hijack: %w", err)
	}
	go f.pipe.pump(conn)
	return formalFed{conn, f.pipe}, brw, nil
}

// formalHijacker hands websocket.Accept the pipe.
type formalHijacker struct {
	*httptest.ResponseRecorder

	conn net.Conn
}

func (h formalHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

type formalRead struct {
	n   int
	err error
}

// formalStartRead reads until a Read returns bytes or an error.
func formalStartRead(conn net.Conn) chan formalRead {
	done := make(chan formalRead, 1)
	go func() {
		buf := make([]byte, formalBuffer)
		for {
			if n, err := conn.Read(buf); n > 0 || err != nil {
				done <- formalRead{n, err}
				return
			}
		}
	}()
	return done
}

// formalOutcome names what a returned Read did, in the model's words.
func formalOutcome(conn *netConn, got formalRead) string {
	conn.readMu.Lock()
	eofed := conn.eofed
	conn.readMu.Unlock()
	switch {
	case got.n > 0:
		return "data"
	case errors.Is(got.err, os.ErrDeadlineExceeded):
		return "expired"
	case eofed && errors.Is(got.err, io.EOF):
		return "eof"
	case strings.Contains(got.err.Error(), "unexpected frame type"):
		return "wrongType"
	}
	return "error"
}

// formalStuckRead is the outcome of a Read that should have returned.
const formalStuckRead = "Read is still waiting"

// formalRig drives one conn inside a synctest bubble.
type formalRig struct {
	pipe   *formalPipe
	ws     *websocket.Conn
	conn   *netConn
	read   chan formalRead // the Read in flight, nil when none
	queued string          // the frame the peer sent that no Read took
	wrong  bool
}

func newFormalRig(t *testing.T) *formalRig {
	t.Helper()
	pipe := newFormalPipe()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAA==")
	ws, err := websocket.Accept(formalHijacker{httptest.NewRecorder(), pipe}, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, ok := NetConn(t.Context(), ws, websocket.MessageBinary, "").(*netConn)
	if !ok {
		t.Fatal("NetConn returns another type")
	}
	return &formalRig{pipe: pipe, ws: ws, conn: conn}
}

// collect returns the outcome of a Read that has returned, or "".
func (rig *formalRig) collect() string {
	if rig.read == nil {
		return ""
	}
	select {
	case got := <-rig.read:
		rig.read = nil
		out := formalOutcome(rig.conn, got)
		rig.wrong = rig.wrong || out == "wrongType"
		if out == "data" {
			rig.queued = ""
		}
		return out
	default:
		return ""
	}
}

// formalRest is a new conn in the model's words.
func formalRest() map[string]any {
	return map[string]any{
		"rd": "idle", "reading": "no", "late": "no", "firing": "no", "canceled": "no",
		"sent": "none", "conn": "open", "eof": "no", "wrong": "no",
	}
}

// observe reports the conn in the model's words. Between calls the read timer's
// callback is never part way through, so firing stays "no".
func (rig *formalRig) observe(t *testing.T) string {
	t.Helper()
	state := formalRest()
	if rig.conn.reading.Load() {
		state["reading"] = "yes"
	}
	if rig.conn.readContext.Err() != nil {
		state["canceled"] = "yes"
	}
	if rig.read != nil {
		state["rd"] = "waiting"
	} else {
		rig.conn.readMu.Lock()
		if rig.conn.eofed {
			state["eof"] = "yes"
		}
		rig.conn.readMu.Unlock()
	}
	if rig.pipe.isEnded() {
		state["conn"] = "dropped"
	} else if rig.queued != "" {
		state["sent"] = rig.queued
	}
	if rig.conn.afterReadDeadline.Load() {
		state["late"] = "yes"
	}
	if rig.wrong {
		state["wrong"] = "yes"
	}
	rig.audit(t)
	return fmt.Sprint(state)
}

// audit classifies every field of netConn, so that two states the model treats
// as one cannot differ in something no test looks at.
func (rig *formalRig) audit(t *testing.T) {
	t.Helper()
	fields := []string{
		// Read by observe and audit.
		"reading", "afterReadDeadline", "readContext", "eofed",
		// The connection, seen through outcomes and the pipe.
		"c",
		// Constant.
		"msgType", "remoteAddr",
		// The write side, which no step drives.
		"writeTimer", "writeContext", "writing", "afterWriteDeadline",
		// Behind afterReadDeadline and readContext.
		"readTimer",
		// Guards eofed and reader.
		"readMu",
		// The rest of a message that a Read took part of; the test's Read
		// goes past it.
		"reader",
	}
	for field := range reflect.TypeFor[netConn]().Fields() {
		if !slices.Contains(fields, field.Name) {
			t.Fatalf("field audit: netConn.%s is not classified", field.Name)
		}
	}
	if reading := rig.conn.reading.Load(); reading != (rig.read != nil) {
		t.Fatalf("reading is %v with a Read in flight: %v", reading, rig.read != nil)
	}
}

// step makes one call and returns its outcome in the model's words. A call that
// the conn's state does not allow is not made and returns "no".
func (rig *formalRig) step(t *testing.T, call string) string {
	t.Helper()
	switch call {
	case "Read":
		return rig.startRead()
	case "PeerMessage":
		return rig.peerSends("msg", formalMessage)
	case "PeerHalfWrong":
		return rig.peerSends("wrong", formalHalfText)
	case "PeerClose":
		return rig.peerSends("close", formalGoodbye)
	case "PeerDrop":
		return rig.peerDrops()
	case "ReadDeadline":
		return rig.deadlinePasses(t)
	case "CloseConn":
		return rig.closeConn()
	}
	t.Fatalf("cannot drive %s", call)
	return ""
}

// returned is the outcome of a Read that has to have returned by now.
func (rig *formalRig) returned() string {
	synctest.Wait()
	if out := rig.collect(); out != "" {
		return out
	}
	return formalStuckRead
}

func (rig *formalRig) startRead() string {
	if rig.read != nil {
		return "no"
	}
	rig.read = formalStartRead(rig.conn)
	synctest.Wait()
	switch out := rig.collect(); {
	case out != "":
		return out
	case rig.queued != "" && !rig.conn.afterReadDeadline.Load():
		return formalStuckRead
	}
	return "waits"
}

func (rig *formalRig) peerSends(kind string, frame []byte) string {
	if rig.pipe.isEnded() || rig.queued != "" {
		return "no"
	}
	rig.pipe.feed(frame)
	if rig.read != nil {
		return rig.returned()
	}
	synctest.Wait()
	rig.queued = kind
	return "queued"
}

func (rig *formalRig) peerDrops() string {
	if rig.pipe.isEnded() || rig.read == nil {
		return "no"
	}
	rig.pipe.end()
	return rig.returned()
}

func (rig *formalRig) deadlinePasses(t *testing.T) string {
	t.Helper()
	if rig.conn.afterReadDeadline.Load() {
		return "no"
	}
	if err := rig.conn.SetReadDeadline(time.Now().Add(formalDeadline)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(formalDeadline + formalDeadline)
	if rig.read != nil {
		return rig.returned()
	}
	synctest.Wait()
	return "set"
}

// closeConn closes the connection as a signaling stream's Close does, with
// CloseNow, and reports whether that returns with no further step.
func (rig *formalRig) closeConn() string {
	done := make(chan struct{})
	go func() {
		// The step's outcome is whether CloseNow returns, whatever it reports.
		_ = rig.ws.CloseNow()
		close(done)
	}()
	synctest.Wait()
	rig.collect()
	select {
	case <-done:
		return "returns"
	default:
		return "waits"
	}
}

func (rig *formalRig) teardown(t *testing.T) {
	t.Helper()
	rig.pipe.end()
	synctest.Wait()
	// The conn may be closed already, which is no failure here.
	_ = rig.ws.CloseNow()
	if err := rig.conn.SetReadDeadline(time.Time{}); err != nil {
		t.Error(err)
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

// formalEdge is one step of the read side as TLC printed it.
type formalEdge struct {
	from, call, out, to string
}

var (
	formalEdgeText  = regexp.MustCompile(`(?s)<<\s*"EDGE",.*?"END"\s*>>`)
	formalStatesRow = regexp.MustCompile(`(\d+) states generated, \d+ distinct states found, 0 states left on queue\.`)
)

// formalGraph reads the read side's edges from TLC's output, by state and call.
// It fails unless it reads every step TLC generated.
func formalGraph(t *testing.T, path string) map[string]map[string]formalEdge {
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
	graph := map[string]map[string]formalEdge{}
	for _, one := range printed {
		edge, ok := formalReadEdge(t, one)
		if !ok {
			continue
		}
		if !slices.Contains(formalAlphabet, edge.call) {
			t.Fatalf("an edge for %s, which this test cannot drive", edge.call)
		}
		if graph[edge.from] == nil {
			graph[edge.from] = map[string]formalEdge{}
		}
		if _, twice := graph[edge.from][edge.call]; twice {
			t.Fatalf("two edges for %s from %s", edge.call, edge.from)
		}
		graph[edge.from][edge.call] = edge
	}
	return graph
}

// formalReadEdge reads one edge. ok is false for an edge of the connect side.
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
	if v[1] != "read" {
		return formalEdge{}, false
	}
	before, okBefore := v[3].(map[string]any)
	event, okEvent := v[4].([]any)
	after, okAfter := v[7].(map[string]any)
	if !okBefore || !okEvent || !okAfter || len(event) != formalEventValues {
		t.Fatalf("cannot read the edge %s", one)
	}
	return formalEdge{
		from: fmt.Sprint(before),
		call: fmt.Sprint(event[0]),
		out:  fmt.Sprint(event[2]),
		to:   fmt.Sprint(after),
	}, true
}

// formalReplay takes a new conn along path, comparing each step with the
// model's.
func formalReplay(t *testing.T, graph map[string]map[string]formalEdge, start string, path []string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		rig := newFormalRig(t)
		defer rig.teardown(t)
		state := start
		for i, call := range path {
			edge := graph[state][call]
			out := rig.step(t, call)
			if got := rig.observe(t); out != edge.out || got != edge.to {
				t.Fatalf("after %v, %s:\ncode  %q %s\nmodel %q %s", path[:i], call, out, got, edge.out, edge.to)
			}
			state = edge.to
		}
	})
}

func TestFormalReadReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: the model's check script sets it")
	}
	graph := formalGraph(t, path)
	start := fmt.Sprint(formalRest())
	paths := map[string][]string{start: nil}
	for queue := []string{start}; len(queue) > 0; queue = queue[1:] {
		state := queue[0]
		for _, call := range formalAlphabet {
			edge, ok := graph[state][call]
			if !ok {
				t.Fatalf("no edge for %s from %s", call, state)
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

func formalAwait[T any](t *testing.T, ch <-chan T, what string) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-time.After(formalTraceWait):
		t.Fatalf("no %s within %v", what, formalTraceWait)
	}
	return v
}

// formalLoop is a conn and what holds the other end of it.
type formalLoop struct {
	conn      *netConn
	peer      *websocket.Conn
	raw       net.Conn    // the peer's TCP connection, which takes what the WebSocket API cannot send
	transport *formalPipe // the conn reads its TCP connection through it
}

// formalPeers connects a conn to a WebSocket client over loopback TCP.
func formalPeers(t *testing.T) formalLoop {
	t.Helper()
	transport := newFormalPipe()
	transport.parked = make(chan struct{}, 1)
	conns := make(chan net.Conn, 1)
	finished := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(formalFeeder{w, transport}, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		conns <- NetConn(context.WithoutCancel(r.Context()), c, websocket.MessageBinary, r.RemoteAddr)
		<-finished
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(finished) })

	var raw net.Conn
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { raw = info.Conn },
	})
	peer, _, err := websocket.Dial(ctx, srv.URL, nil) //nolint:bodyclose // Dial sets resp.Body to nil on success.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.CloseNow() })
	conn, ok := formalAwait(t, conns, "accepted conn").(*netConn)
	if !ok {
		t.Fatal("NetConn returns another type")
	}
	return formalLoop{conn, peer, raw, transport}
}

func TestFormalReadTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: the model's check script sets it")
	}
	loop := formalPeers(t)
	conn, peer, raw, transport := loop.conn, loop.peer, loop.raw, loop.transport
	var events []string
	record := func(name, out string) {
		events = append(events, fmt.Sprintf("<<%q, %q, %q>>", name, "-", out))
	}
	var read chan formalRead
	// start makes a Read with nothing to read, and records it once it waits.
	start := func() {
		select {
		case <-transport.parked: // of an earlier Read
		default:
		}
		read = formalStartRead(conn)
		select {
		case <-transport.parked:
		case got := <-read:
			t.Fatalf("Read returned %d bytes and %v with nothing sent", got.n, got.err)
		case <-time.After(formalTraceWait):
			t.Fatalf("Read did not wait in the transport within %v", formalTraceWait)
		}
		record("Read", "waits")
	}
	outcome := func() string {
		return formalOutcome(conn, formalAwait(t, read, "result of Read"))
	}
	send := func() {
		if err := peer.Write(t.Context(), websocket.MessageBinary, []byte("data")); err != nil {
			t.Fatal(err)
		}
	}

	start()
	send()
	record("PeerMessage", outcome())
	send()
	record("PeerMessage", "queued")
	read = formalStartRead(conn)
	record("Read", outcome())
	start()
	if _, err := raw.Write(formalHalfText); err != nil {
		t.Fatal(err)
	}
	record("PeerHalfWrong", outcome())
	read = formalStartRead(conn)
	record("Read", outcome())
	closed := make(chan struct{})
	go func() {
		// The Read that met the wrong type has closed the conn already.
		_ = conn.c.CloseNow()
		close(closed)
	}()
	formalAwait(t, closed, "return of CloseNow")
	record("CloseConn", "returns")

	out := filepath.Join(dir, "TraceRead")
	if err := os.MkdirAll(out, formalDirMode); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n  " + strings.Join(events, ",\n  ") + "\n>>\n====\n"
	if err := os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), formalFileMode); err != nil {
		t.Fatal(err)
	}
}

// drop ends a rig that no synctest bubble holds.
func (rig *formalRig) drop() {
	rig.pipe.end()
	// The conn may be closed already, which is no failure here.
	_ = rig.ws.CloseNow()
}

// TestFormalCallMarksItselfBeforeItReadsItsDeadline holds that Read and Write
// mark themselves in progress before they read their deadlines. The read timer
// and the write timer set the flag before they look for the mark, so the other
// order can lose a deadline. The replay makes each call whole and the model has
// no Write, so neither sees it. With a call marked as in progress and its
// deadline passed, a second call has to meet the mark first.
func TestFormalCallMarksItselfBeforeItReadsItsDeadline(t *testing.T) {
	rig := newFormalRig(t)
	t.Cleanup(rig.drop)
	for _, side := range []struct {
		name       string
		mark, late *atomic.Bool
		call       func([]byte) (int, error)
		want       string
	}{
		{"Read", &rig.conn.reading, &rig.conn.afterReadDeadline, rig.conn.Read, "Concurrent reads not allowed"},
		{"Write", &rig.conn.writing, &rig.conn.afterWriteDeadline, rig.conn.Write, "Concurrent writes not allowed"},
	} {
		side.mark.Store(true)
		side.late.Store(true)
		var (
			met any
			n   int
			err error
		)
		func() {
			defer func() { met = recover() }()
			n, err = side.call(nil)
		}()
		if met != side.want {
			t.Errorf("%s read its deadline before it marked itself in progress: %d, %v, panic %v",
				side.name, n, err, met)
		}
	}
}
