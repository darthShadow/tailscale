// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

// The bind part of Shunpike's formal/receive_lifecycle on this package: the IPv6 receive function of each Open against
// Close, reopen and socket rebinding. TestReceiveLifetimeReplay takes every edge of the model on the real code, and
// TestReceiveLifetimeTraces records random runs of the code for the model to accept. Shunpike's
// scripts/verify-formal.sh runs both.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/tailscale/wireguard-go/conn"

	"tailscale.com/health"
	"tailscale.com/net/batching"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
)

const (
	// receiveOpens and receiveSockets are the model's MaxOpens and MaxSocks.
	receiveOpens   = 2
	receiveSockets = 3
	// receiveInitial is the number of initial states of the model: one for the bind, one for the engine and two for
	// the queue.
	receiveInitial = 4
	receiveStart   = `<<FALSE,0,1,<<"up">>,<<0>>,FALSE,1,1,<<<<"idle",0>>,<<"idle",0>>>>,FALSE>>`
)

// receiveBuffers holds one loopback socket per generation, each with its own receive buffer size, so that the reported
// size tells which socket it was read from. The fake sockets hand these out for that read only.
type receiveBuffers struct {
	conns [receiveSockets]*net.UDPConn
	gen   map[int]int // the granted size to its generation
}

func newReceiveBuffers(t *testing.T) *receiveBuffers {
	t.Helper()
	b := &receiveBuffers{gen: map[int]int{}}
	for i := range b.conns {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if err := c.SetReadBuffer((i + 1) * 16 << 10); err != nil {
			t.Fatal(err)
		}
		b.conns[i] = c
		size := grantedReceiveBuffer(&receiveSocket{udp: c})
		if size == 0 || b.gen[size] != 0 {
			t.Fatalf("receive buffers do not tell the sockets apart: socket %d was granted %d", i+1, size)
		}
		b.gen[size] = i + 1
	}
	return b
}

// receiveSocket is one generation of the IPv6 socket. A read is held until the test resumes it, and Close only marks
// the socket, so the test decides when a read on a closed socket returns.
type receiveSocket struct {
	*idlePacketConn

	w      *receiveWorld
	gen    int
	udp    *net.UDPConn
	closed bool // under w.mu
}

func (s *receiveSocket) SyscallConn() (syscall.RawConn, error) {
	raw, err := s.udp.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("syscall conn of socket %d: %w", s.gen, err)
	}
	return raw, nil
}

func (s *receiveSocket) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv6loopback, Port: s.gen} }

func (s *receiveSocket) Close() error {
	s.w.mu.Lock()
	defer s.w.mu.Unlock()
	s.closed = true
	return nil
}

func (s *receiveSocket) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	w := s.w
	w.mu.Lock()
	r := slices.IndexFunc(w.readers[:], func(r receiveReader) bool { return &r.slab[0] == &p[0] })
	w.readers[r].socket = s
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.readers[r].socket = nil
		w.mu.Unlock()
	}()
	select {
	case datagram := <-w.readers[r].resume:
		if datagram {
			return copy(p, "wireguard"), netip.MustParseAddrPort("192.0.2.1:1234"), nil
		}
	case <-w.free:
	}
	return 0, netip.AddrPort{}, net.ErrClosed
}

type receiveListener struct{ w *receiveWorld }

func (ln receiveListener) ListenPacket(_ context.Context, network, _ string) (net.PacketConn, error) {
	if network != "udp6" {
		return &idlePacketConn{newBlockForeverConn()}, nil
	}
	w := ln.w
	if w.refuse {
		return nil, errors.New("bind refused")
	}
	gen := len(w.born) + 1
	return &receiveSocket{
		idlePacketConn: &idlePacketConn{newBlockForeverConn()},
		w:              w, gen: gen, udp: w.buffers.conns[gen-1],
	}, nil
}

type receiveReader struct {
	fn     conn.ReceiveFunc // nil until its Open
	slab   []byte
	resume chan bool         // true hands the held read a datagram, false an error
	result chan receiveEnded // what the running call returned
	socket *receiveSocket    // the fake socket whose read holds it
	busy   bool              // a call is running
	done   bool              // a call returned net.ErrClosed
}

type receiveEnded struct {
	n   int
	err error
}

// receiveWorld is one Conn and what the test remembers of it: the model's state that the code does not hold.
type receiveWorld struct {
	t       *testing.T
	c       *Conn
	buffers *receiveBuffers
	free    chan struct{} // closed by stop: no read is held afterwards
	refuse  bool          // the listener refuses the IPv6 socket
	derp    conn.ReceiveFunc

	mu      sync.Mutex
	readers [receiveOpens]receiveReader

	opens  int
	kinds  []string // per generation
	born   []int    // per generation, the Opens that had ended when it was installed
	dead   []*blockForeverConn
	stolen bool
}

// newReceiveWorld is called inside a synctest bubble.
func newReceiveWorld(t *testing.T, buffers *receiveBuffers) *receiveWorld {
	t.Helper()
	w := &receiveWorld{t: t, buffers: buffers, free: make(chan struct{})}
	for i := range w.readers {
		w.readers[i] = receiveReader{
			slab:   make([]byte, batching.ReadSlabMultiple),
			resume: make(chan bool, 1),
			result: make(chan receiveEnded, 1),
		}
	}
	bus := eventbustest.NewBus(t)
	c, err := NewConn(Options{
		Logf:                   logger.Discard, // a replay makes thousands of Conns
		EventBus:               bus,
		NetMon:                 netmon.NewStatic(),
		HealthTracker:          health.NewTracker(bus),
		Metrics:                new(usermetric.Registry),
		DisablePortMapper:      true,
		TestOnlyPacketListener: receiveListener{w},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.privateKey = key.NewNode()
	c.publicKeyAtomic.Store(c.privateKey.Public())
	c.havePrivateKey.Store(true)
	w.c = c
	w.installed()
	return w
}

// stop lets every goroutine of the world run to its end. It wakes any read still waiting on a placeholder, so that a
// failed test does not also deadlock its bubble.
func (w *receiveWorld) stop() {
	close(w.free)
	_ = w.c.Close()
	for _, p := range w.dead {
		p.mu.Lock()
		p.closed = true
		p.cond.Broadcast()
		p.mu.Unlock()
	}
}

// bindClosed reports whether the bind is closed.
func (w *receiveWorld) bindClosed() bool { return w.c.bind.isClosed() }

// ended is the number of Opens that have ended.
func (w *receiveWorld) ended() int {
	if w.bindClosed() {
		return w.opens
	}
	return w.opens - 1
}

// installed records the socket that the last bind installed.
func (w *receiveWorld) installed() {
	switch s := w.c.pconn6.connAt(0).(type) {
	case *receiveSocket:
		w.kinds = append(w.kinds, "up")
	case *blockForeverConn:
		w.kinds = append(w.kinds, "dead")
		w.dead = append(w.dead, s)
	default:
		w.t.Fatalf("the IPv6 socket is a %T", s)
	}
	w.born = append(w.born, w.ended())
}

// see returns the model's BindKey as TLC prints it, without spaces.
func (w *receiveWorld) see() string {
	w.t.Helper()
	gen := len(w.kinds)
	current := w.c.pconn6.connAt(0)
	var shut bool
	switch s := current.(type) {
	case *receiveSocket:
		w.mu.Lock()
		shut = s.closed
		w.mu.Unlock()
	case *blockForeverConn:
		s.mu.Lock()
		shut = s.closed
		s.mu.Unlock()
	default:
		w.t.Fatalf("the IPv6 socket is a %T", s)
	}
	// A placeholder does not record its reads, so a busy read that no socket holds is inferred to be on the current
	// generation, not observed there. So every replaced placeholder must be closed, which is what ends its reads.
	for _, p := range w.dead {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if !closed && p != current {
			w.t.Fatal("a replaced placeholder socket was left open")
		}
	}
	rcv := 0
	if size := w.c.ReceiveBufferBytes(); size != 0 {
		if rcv = w.buffers.gen[size]; rcv == 0 {
			w.t.Fatalf("receive buffer of %d bytes belongs to no socket", size)
		}
	}
	var reads [receiveOpens]string
	for i := range reads {
		w.mu.Lock()
		r := w.readers[i]
		w.mu.Unlock()
		var st string
		on := 0
		switch {
		case r.done:
			st = "done"
		case r.busy && r.socket != nil:
			st, on = "parked", r.socket.gen
		case r.busy:
			st, on = "parked", gen
		default:
			st = "idle"
		}
		reads[i] = fmt.Sprintf("<<%q,%d>>", st, on)
	}
	born := make([]string, len(w.born))
	for i, n := range w.born {
		born[i] = strconv.Itoa(n)
	}
	kinds := make([]string, len(w.kinds))
	for i, k := range w.kinds {
		kinds[i] = strconv.Quote(k)
	}
	b := func(v bool) string { return strings.ToUpper(strconv.FormatBool(v)) }
	return fmt.Sprintf("<<%s,%d,%d,<<%s>>,<<%s>>,%s,%d,%d,<<%s>>,%s>>", b(!w.bindClosed()), w.opens, gen,
		strings.Join(kinds, ","), strings.Join(born, ","), b(shut), w.c.LocalPort6(), rcv,
		strings.Join(reads[:], ","), b(w.stolen))
}

// call runs reader i's receive function once, on its own goroutine.
func (w *receiveWorld) call(i int) {
	w.mu.Lock()
	r := &w.readers[i]
	r.busy = true
	fn, slab, result := r.fn, r.slab, r.result
	w.mu.Unlock()
	go func() {
		n, err := fn(slab, make([]conn.ReceivedPacket, 1))
		result <- receiveEnded{n, err}
	}()
}

// openBind opens the bind and keeps the new IPv6 receive function.
func (w *receiveWorld) openBind() {
	fns, _, err := w.c.bind.Open(0)
	if err != nil {
		w.t.Fatal(err)
	}
	// The receive functions are IPv4, IPv6 and DERP.
	w.readers[w.opens].fn, w.derp = fns[1], fns[2]
	w.opens++
}

// closeBind closes the bind.
func (w *receiveWorld) closeBind() {
	if err := w.c.bind.Close(); err != nil {
		w.t.Fatal(err)
	}
	// Close leaves one empty result for the DERP receive function, which the next Close needs gone.
	slab := make([]byte, batching.ReadSlabMultiple)
	if _, err := w.derp(slab, make([]conn.ReceivedPacket, 1)); !errors.Is(err, net.ErrClosed) {
		w.t.Fatalf("DERP receive after Close = %v, want net.ErrClosed", err)
	}
}

// enabled returns the calls the code can take now, each under its name in the model.
func (w *receiveWorld) enabled() map[string]func() {
	calls := map[string]func(){}
	if !w.bindClosed() {
		calls[`<<"BindClose">>`] = w.closeBind
	} else if w.opens < receiveOpens {
		calls[`<<"Open">>`] = w.openBind
	}
	if len(w.kinds) < receiveSockets {
		for _, ok := range []bool{true, false} {
			calls[fmt.Sprintf(`<<"Rebind",%s>>`, strings.ToUpper(strconv.FormatBool(ok)))] = func() {
				w.refuse = !ok
				err := w.c.bindSocket(&w.c.pconn6, "udp6", keepCurrentPort)
				if (err == nil) != ok {
					w.t.Fatalf("bindSocket = %v with the listener refusing %t", err, !ok)
				}
				w.installed()
			}
		}
	}
	finished := w.opens == receiveOpens && w.bindClosed() && len(w.kinds) == receiveSockets
	for i := range receiveOpens {
		w.mu.Lock()
		r := w.readers[i]
		var closed bool
		if r.socket != nil {
			closed = r.socket.closed
		}
		w.mu.Unlock()
		finished = finished && r.done
		if r.fn == nil || r.done {
			continue
		}
		if !r.busy {
			calls[fmt.Sprintf(`<<"Call",%d>>`, i+1)] = func() { w.call(i) }
			continue
		}
		if r.socket == nil {
			continue
		}
		calls[fmt.Sprintf(`<<"ReadData",%d>>`, i+1)] = func() {
			// A datagram from a socket that was installed after this Open ended belongs to a later Open.
			w.stolen = w.stolen || i < w.born[r.socket.gen-1]
			r.resume <- true
		}
		if closed {
			calls[fmt.Sprintf(`<<"ReadErr",%d>>`, i+1)] = func() { r.resume <- false }
		}
	}
	if finished {
		calls[`<<"BindDone">>`] = func() {}
	}
	return calls
}

// do makes one enabled call, waits for the code to block and returns the model's state.
func (w *receiveWorld) do(call string) string {
	w.t.Helper()
	act := w.enabled()[call]
	if act == nil {
		w.t.Fatalf("the code cannot take %s in %s", call, w.see())
	}
	act()
	synctest.Wait()
	for i := range w.readers {
		r := &w.readers[i]
		select {
		case got := <-r.result:
			done := errors.Is(got.err, net.ErrClosed) && got.n == 0
			if !done && (got.err != nil || got.n != 1) {
				w.t.Fatalf("receive = %d, %v, want one datagram or net.ErrClosed", got.n, got.err)
			}
			w.mu.Lock()
			r.busy, r.done = false, done
			w.mu.Unlock()
		default:
		}
	}
	return w.see()
}

var (
	receiveEdgeBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	receiveEdgeEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	receiveSearched  = regexp.MustCompile(
		`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`,
	)
)

type receiveEdge struct{ outcome, to string }

// receiveSplit returns the elements of a TLA+ tuple written without spaces.
func receiveSplit(tuple string) []string {
	inner := strings.TrimSuffix(strings.TrimPrefix(tuple, "<<"), ">>")
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(inner); i++ {
		switch {
		case strings.HasPrefix(inner[i:], "<<"):
			depth, i = depth+1, i+1
		case strings.HasPrefix(inner[i:], ">>"):
			depth, i = depth-1, i+1
		case inner[i] == ',' && depth == 0:
			out, from = append(out, inner[from:i]), i+1
		default: // the byte stays in the current element
		}
	}
	return append(out, inner[from:])
}

// receiveGraph reads the edges of one part, by state and then by call. Every state TLC generates but the initial ones
// is an edge, so a step that prints none is counted.
func receiveGraph(t *testing.T, part string) map[string]map[string]receiveEdge {
	t.Helper()
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: Shunpike's scripts/verify-formal.sh runs this test")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	total := receiveSearched.FindSubmatch(data)
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	chunks := receiveEdgeBegin.Split(string(data), -1)[1:]
	if n, err := strconv.Atoi(string(total[1])); err != nil || len(chunks) != n-receiveInitial {
		t.Fatalf("printed edges read: %d, TLC generated %s states, %d of them initial",
			len(chunks), total[1], receiveInitial)
	}
	graph := map[string]map[string]receiveEdge{}
	for _, chunk := range chunks {
		stop := receiveEdgeEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		edge := receiveSplit("<<" + strings.Join(strings.Fields(chunk[:stop[0]]), "") + ">>")
		if len(edge) != 4 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		if edge[0] != strconv.Quote(part) {
			continue
		}
		from, step, to := edge[1], receiveSplit(edge[2]), edge[3]
		if graph[from] == nil {
			graph[from] = map[string]receiveEdge{}
		}
		if _, ok := graph[from][step[0]]; ok {
			t.Fatalf("state %s has two edges for %s", from, step[0])
		}
		graph[from][step[0]] = receiveEdge{outcome: step[1], to: to}
	}
	return graph
}

// receiveAudit fails on a field that the model and this file have not classified: it could carry state that the model
// lacks.
func receiveAudit(t *testing.T) {
	t.Helper()
	for _, audit := range []struct {
		of     reflect.Type
		fields []string
	}{
		{reflect.TypeFor[connBind](), []string{"Conn", "mu", "closed", "receiveLifetime"}},
		{reflect.TypeFor[udpReceiveLifetime](), []string{"mu", "closed"}},
		{reflect.TypeFor[RebindingUDPConn](), []string{"groupAtomic", "rcvBuf", "mu", "group", "port"}},
		{reflect.TypeFor[socketGroup](), []string{"conns", "bound"}},
		{reflect.TypeFor[blockForeverConn](), []string{"mu", "cond", "closed"}},
	} {
		for field := range audit.of.Fields() {
			if !slices.Contains(audit.fields, field.Name) {
				t.Fatalf("field audit: %s.%s is not classified", audit.of.Name(), field.Name)
			}
		}
	}
}

// TestReceiveLifetimeReplay takes every call from every state of the bind part, each on a fresh Conn that the shortest
// path led there. The code must offer the model's calls and no other, and show its next state.
func TestReceiveLifetimeReplay(t *testing.T) {
	receiveAudit(t)
	graph := receiveGraph(t, "bind")
	buffers := newReceiveBuffers(t)
	prefix := map[string][]string{receiveStart: nil}
	order := []string{receiveStart}
	edges := 0
	for i := 0; i < len(order); i++ {
		from := order[i]
		calls := slices.Sorted(maps.Keys(graph[from]))
		if len(calls) == 0 {
			t.Fatalf("the code reached %s by %q, a state the model does not have", from, prefix[from])
		}
		for j, call := range calls {
			want := graph[from][call]
			synctest.Test(t, func(t *testing.T) {
				w := newReceiveWorld(t, buffers)
				defer w.stop()
				for _, c := range prefix[from] {
					w.do(c)
				}
				if j == 0 {
					enabled := w.enabled()
					for _, c := range calls {
						if enabled[c] == nil {
							t.Fatalf("cannot drive the edge %s of %s, reached by %q", c, from, prefix[from])
						}
					}
					for c := range enabled {
						if _, ok := graph[from][c]; !ok {
							t.Fatalf("missing edge: the code can take %s in %s, reached by %q", c, from, prefix[from])
						}
					}
				}
				if got := w.do(call); got != want.to || want.outcome != `"ok"` {
					t.Fatalf("the code differs from the model: after %q, %s gives %s, the model %s %s",
						prefix[from], call, got, want.outcome, want.to)
				}
			})
			if t.Failed() {
				t.FailNow()
			}
			edges++
			if _, ok := prefix[want.to]; !ok {
				prefix[want.to] = append(slices.Clone(prefix[from]), call)
				order = append(order, want.to)
			}
		}
	}
	if len(order) != len(graph) {
		t.Fatalf("the model has %d states of the bind, the calls reach %d", len(graph), len(order))
	}
	t.Logf("replay: bind states=%d edges=%d", len(order), edges)
}

// TestReceiveLifetimeTraces records seeded random runs of the bind as the module that Shunpike's
// formal/receive_lifecycle/TraceBind.cfg has TLC accept.
func TestReceiveLifetimeTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: Shunpike's scripts/verify-formal.sh runs this test")
	}
	const planned = 600 // TraceBind.cfg has the same number
	rng := rand.New(rand.NewPCG(1, 2))
	buffers := newReceiveBuffers(t)
	entries := make([]string, 0, planned)
	for len(entries) < planned {
		synctest.Test(t, func(t *testing.T) {
			w := newReceiveWorld(t, buffers)
			defer w.stop()
			if len(entries) > 0 {
				entries = append(entries, fmt.Sprintf(`<<<<"Reset">>,"ok",%s>>`, w.see()))
			}
			for len(entries) < planned {
				calls := slices.Sorted(maps.Keys(w.enabled()))
				call := calls[rng.IntN(len(calls))]
				if call == `<<"BindDone">>` || rng.IntN(30) == 0 {
					return
				}
				entries = append(entries, fmt.Sprintf(`<<%s,"ok",%s>>`, call, w.do(call)))
			}
		})
		if t.Failed() {
			t.FailNow()
		}
	}
	out := filepath.Join(dir, "TraceBind")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n" + strings.Join(entries, ",\n") + "\n>>\n====\n"
	if err := os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), 0o644); err != nil {
		t.Fatal(err)
	}
}
