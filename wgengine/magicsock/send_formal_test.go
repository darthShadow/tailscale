// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package magicsock

// This file ties Shunpike's formal/magicsock_send model to the code.
//
// TestMagicsockSendTable records in testdata what a failed send does to the
// local-network denial flag, whether it rebinds, and which discovery pings are
// skipped. The model reads that table.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/health"
	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
)

var updateSendTable = flag.Bool("update-magicsock_send-table", false, "write testdata/magicsock_send_table.tla")

const sendTableFile = "testdata/magicsock_send_table.tla"

// The two addresses the model tells apart.
var (
	formalLocalAddr  = netip.MustParseAddrPort("192.168.1.10:41641")
	formalPublicAddr = netip.MustParseAddrPort("203.0.113.5:41641")
)

func formalAddr(name string) netip.AddrPort {
	if name == "local" {
		return formalLocalAddr
	}
	return formalPublicAddr
}

// tlaBool is v as TLA+ writes it.
func tlaBool(v bool) string { return strings.ToUpper(strconv.FormatBool(v)) }

// sendFailure is errno as a UDP send returns it.
func sendFailure(errno syscall.Errno) error {
	return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", errno)}
}

// denialCase is what a Conn knows of local-network refusals when a send fails:
// whether the generation the send loaded is still current, whether a send is
// denied, and whether the platform gates the local network.
type denialCase struct{ current, denied, gated bool }

// errorKind is a kind of error the model tells apart, with errors of that kind.
type errorKind struct {
	name   string
	errnos []syscall.Errno
}

func setDenial(c *Conn, d denialCase) {
	const generation = 5 // any generation with one before it
	word := uint64(generation) << 1
	if d.denied {
		word |= 1
	}
	c.localDenied.Store(word)
	c.gatesLocalNetwork = d.gated
}

// decideSend puts c in the given case, fails a send and reports the flag
// afterwards and whether magicsock rebound.
func decideSend(c *Conn, d denialCase, addr netip.Addr, errno syscall.Errno) (flagAfter, rebind bool) {
	setDenial(c, d)
	gen := c.localDenyGen()
	if !d.current {
		gen--
	}
	c.lastErrRebind.Store(time.Time{})
	before := metricRebindCalls.Value()
	c.maybeRebindOnSendError(gen, addr, sendFailure(errno))
	synctest.Wait()
	return c.LocalSendDenied(), metricRebindCalls.Value() != before
}

// sendRow is the table's row for a send to addr that fails with an error of
// kind. It fails the test if two errors of the kind are treated differently.
func sendRow(t *testing.T, c *Conn, d denialCase, addr string, kind errorKind) (row string) {
	t.Helper()
	for _, errno := range kind.errnos {
		after, rebind := decideSend(c, d, formalAddr(addr).Addr(), errno)
		got := fmt.Sprintf("  <<<<%s, %s, %s, %q, %q>>, <<%s, %s>>>>",
			tlaBool(d.current), tlaBool(d.denied), tlaBool(d.gated), addr, kind.name,
			tlaBool(after), tlaBool(rebind))
		if row != "" && got != row {
			t.Fatalf("%v is treated unlike the other %q errors: %s, not %s", errno, kind.name, got, row)
		}
		row = got
	}
	return row
}

// sendRows lists what every failed send does.
func sendRows(t *testing.T, c *Conn) []string {
	t.Helper()
	kinds := []errorKind{
		{"eperm", []syscall.Errno{syscall.EPERM}},
		{"epipe", []syscall.Errno{syscall.EPIPE, syscall.ENOTCONN}},
		{"other", []syscall.Errno{syscall.ENOBUFS, syscall.EINVAL, syscall.ECONNREFUSED}},
	}
	bools := []bool{false, true}
	addrs := []string{"local", "public"}
	rows := make([]string, 0, len(bools)*len(bools)*len(bools)*len(addrs)*len(kinds))
	for _, current := range bools {
		for _, denied := range bools {
			for _, gated := range bools {
				for _, addr := range addrs {
					for _, kind := range kinds {
						rows = append(rows, sendRow(t, c, denialCase{current, denied, gated}, addr, kind))
					}
				}
			}
		}
	}
	return rows
}

// skipRows lists which discovery pings are skipped.
func skipRows(c *Conn) []string {
	bools := []bool{false, true}
	addrs := []string{"local", "public"}
	rows := make([]string, 0, len(bools)*len(bools)*len(addrs)*len(bools))
	for _, denied := range bools {
		for _, gated := range bools {
			for _, addr := range addrs {
				for _, vni := range bools {
					setDenial(c, denialCase{denied: denied, gated: gated})
					ep := epAddr{ap: formalAddr(addr)}
					if vni {
						ep.vni.Set(1)
					}
					rows = append(rows, fmt.Sprintf("  <<<<%s, %s, %q, %s>>, %s>>",
						tlaBool(denied), tlaBool(gated), addr, tlaBool(vni), tlaBool(c.skipLocalCandidate(ep))))
				}
			}
		}
	}
	return rows
}

// sendTable is the text of testdata/magicsock_send_table.tla.
func sendTable(t *testing.T) string {
	t.Helper()
	c := newDenyTestConn(t, func(netip.AddrPort) error { return nil })
	rows, skips := sendRows(t, c), skipRows(c)
	return "---- MODULE magicsock_send_table ----\n" +
		"\\* Code generated by TestMagicsockSendTable in wgengine/magicsock; DO NOT EDIT.\n" +
		"\n" +
		"\\* <<<<current, denied, gated, address, error>>, <<denied after, rebind>>>>\n" +
		"Rows == {\n" + strings.Join(rows, ",\n") + "\n}\n" +
		"\n" +
		"\\* <<<<denied, gated, address, has a VNI>>, ping skipped>>\n" +
		"SkipRows == {\n" + strings.Join(skips, ",\n") + "\n}\n" +
		"====\n"
}

func TestMagicsockSendTable(t *testing.T) {
	var got string
	synctest.Test(t, func(t *testing.T) { got = sendTable(t) })
	if *updateSendTable {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sendTableFile, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(sendTableFile)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	// SplitAfter keeps each newline, and only a last line has none, so two
	// different texts differ in a line that both have.
	gotLines, wantLines := strings.SplitAfter(got, "\n"), strings.SplitAfter(string(want), "\n")
	i := 0
	for gotLines[i] == wantLines[i] {
		i++
	}
	t.Fatalf("table differs at line %d:\ncode: %q\nfile: %q", i+1, gotLines[i], wantLines[i])
}

// The replay. TestMagicsockSendReplay reads every step TLC generated from the
// model and makes the same step on a Conn whose sockets hold each write until
// the test answers it. It runs only from Shunpike's scripts/verify-formal.sh.

type writeKind int

const (
	heldDatagram writeKind = iota // WriteToUDPAddrPort
	heldMessage                   // WriteSegmentsTo
	heldBatch                     // WriteBatchTo
)

type writeAnswer struct {
	sent bool // WriteSegmentsTo's first result
	err  error
}

// heldWrite is a write that its socket holds until the test answers it.
type heldWrite struct {
	sock   *heldSocket
	kind   writeKind
	addr   netip.AddrPort
	batch  int // which batch of the train, from 1
	answer chan writeAnswer
}

type heldWrites struct {
	mu   sync.Mutex
	held []*heldWrite
}

// hold blocks the writing goroutine until the test answers w.
func (h *heldWrites) hold(w heldWrite) writeAnswer {
	w.answer = make(chan writeAnswer)
	h.mu.Lock()
	h.held = append(h.held, &w)
	h.mu.Unlock()
	return <-w.answer
}

// current returns the held write of the local sender and of the train sender,
// each nil if there is none. There is never more than one of each.
func (h *heldWrites) current() (local, train *heldWrite, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, w := range h.held {
		slot := &train
		if w.kind == heldDatagram {
			slot = &local
		}
		if first := *slot; first != nil {
			return nil, nil, fmt.Errorf("one sender has writes of kind %d and %d in flight", first.kind, w.kind)
		}
		*slot = w
	}
	return local, train, nil
}

// reply removes w and lets its write return a.
func (h *heldWrites) reply(w *heldWrite, a writeAnswer) {
	h.mu.Lock()
	for i, other := range h.held {
		if other == w {
			h.held = append(h.held[:i], h.held[i+1:]...)
			break
		}
	}
	h.mu.Unlock()
	w.answer <- a
}

// heldSocket is a batching UDP socket that holds every write to the model's two
// addresses. Writes elsewhere succeed at once.
type heldSocket struct {
	*idlePacketConn

	writes *heldWrites
}

var (
	_ batching.Conn          = (*heldSocket)(nil)
	_ batching.SegmentWriter = (*heldSocket)(nil)
)

func (s *heldSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if addr != formalLocalAddr && addr != formalPublicAddr {
		return len(b), nil
	}
	if a := s.writes.hold(heldWrite{sock: s, kind: heldDatagram, addr: addr}); a.err != nil {
		return 0, a.err
	}
	return len(b), nil
}

func (s *heldSocket) WriteSegmentsTo(_ []byte, _ int, addr netip.AddrPort) (bool, error) {
	a := s.writes.hold(heldWrite{sock: s, kind: heldMessage, addr: addr, batch: 1})
	return a.sent, a.err
}

// WriteBatchTo tells the batch from the first byte of its first datagram.
func (s *heldSocket) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, _ packet.GeneveHeader, offset int) error {
	return s.writes.hold(heldWrite{sock: s, kind: heldBatch, addr: addr, batch: int(buffs[0][offset])}).err
}

func (*heldSocket) ReadBatch([]byte, []batching.ReceivedPacket) (int, error) {
	return 0, errors.ErrUnsupported
}

type heldListener struct{ writes *heldWrites }

func (ln heldListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	idle := &idlePacketConn{blockForeverConn: newBlockForeverConn()}
	return &heldSocket{idlePacketConn: idle, writes: ln.writes}, nil
}

// sendWorld is one Conn with one peer, and what the test remembers of it: the
// model's state that the code does not hold.
type sendWorld struct {
	c      *Conn
	de     *endpoint
	writes *heldWrites

	localGen, trainGen uint64     // the denial generation each sender loaded
	trainDone          chan error // the result of SendSegments
	trainRest          string     // "idle", "ok" or "err", when no write is held
	marks              [2]string  // what of each batch has left

	staleDenial, pingedDenied bool
}

var pendingMarks = [2]string{"pending", "pending"}

// newSendWorld is called inside a synctest bubble.
func newSendWorld(t *testing.T) *sendWorld {
	t.Helper()
	bus := eventbustest.NewBus(t)
	writes := new(heldWrites)
	c, err := NewConn(Options{
		Logf:                   logger.Discard, // a replay makes thousands of Conns
		EventBus:               bus,
		NetMon:                 netmon.NewStatic(),
		HealthTracker:          health.NewTracker(bus),
		Metrics:                new(usermetric.Registry),
		DisablePortMapper:      true,
		TestOnlyPacketListener: heldListener{writes},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.privateKey = key.NewNode()
	c.publicKeyAtomic.Store(c.privateKey.Public())
	c.havePrivateKey.Store(true)
	c.gatesLocalNetwork = true
	de := segmentsPeer(t, c, formalLocalAddr)
	de.mu.Lock()
	de.endpointState[formalLocalAddr] = &endpointState{}
	de.mu.Unlock()
	w := &sendWorld{
		c: c, de: de, writes: writes,
		trainDone: make(chan error, 1), trainRest: "idle", marks: pendingMarks,
	}
	t.Cleanup(w.close)
	return w
}

// close lets every held write succeed, so that no goroutine outlives the bubble.
func (w *sendWorld) close() {
	for {
		synctest.Wait()
		local, train, err := w.writes.current()
		if err != nil || (local == nil && train == nil) {
			break
		}
		for _, held := range []*heldWrite{local, train} {
			if held != nil {
				w.writes.reply(held, writeAnswer{sent: true})
			}
		}
	}
	_ = w.c.Close()
}

// sendState is the model's state, in the order of State in
// MagicsockSendEdges.tla.
type sendState struct {
	flag bool

	localState                  string
	localCurrent, localReplaced bool

	trainState                  string
	batch                       int
	trainCurrent, trainReplaced bool
	trainAddr                   string

	marks                     [2]string
	staleDenial, pingedDenied bool
}

// String writes s as TLC prints State, without the spaces.
func (s sendState) String() string {
	return fmt.Sprintf("<<%s,%q,%s,%s,%q,%d,%s,%s,%q,%q,%q,%s,%s>>",
		tlaBool(s.flag), s.localState, tlaBool(s.localCurrent), tlaBool(s.localReplaced),
		s.trainState, s.batch, tlaBool(s.trainCurrent), tlaBool(s.trainReplaced), s.trainAddr,
		s.marks[0], s.marks[1], tlaBool(s.staleDenial), tlaBool(s.pingedDenied))
}

func (w *sendWorld) replaced(held *heldWrite) bool {
	ruc := &w.c.pconn4
	return ruc.currentConn(0) != held.sock
}

// settle takes the result of a train that has returned.
func (w *sendWorld) settle() {
	select {
	case err := <-w.trainDone:
		w.trainRest = "ok"
		if err != nil {
			w.trainRest = "err"
			w.marks = pendingMarks
		}
	default:
	}
}

func (w *sendWorld) observe() (sendState, error) {
	s := sendState{
		flag:       w.c.LocalSendDenied(),
		localState: "idle",
		trainState: w.trainRest, batch: 1, trainAddr: "local",
		marks:        w.marks,
		staleDenial:  w.staleDenial,
		pingedDenied: w.pingedDenied,
	}
	local, train, err := w.writes.current()
	if err != nil {
		return s, err
	}
	if local != nil {
		s.localState = "sending"
		s.localCurrent = w.localGen == w.c.localDenyGen()
		s.localReplaced = w.replaced(local)
	}
	if train != nil {
		s.trainState = "batch"
		if train.kind == heldMessage {
			s.trainState = "offer"
		}
		s.batch = train.batch
		s.trainCurrent = w.trainGen == w.c.localDenyGen()
		s.trainReplaced = w.replaced(train)
		if train.addr == formalPublicAddr {
			s.trainAddr = "public"
		}
	}
	return s, nil
}

func (w *sendWorld) startLocal() {
	w.localGen = w.c.localDenyGen()
	go func() { _, _ = w.c.sendUDP(formalLocalAddr, []byte("data"), false, false) }()
}

// ping asks the endpoint for a discovery ping and reports whether it sent one.
func (w *sendWorld) ping() string {
	denied := w.c.LocalSendDenied()
	w.localGen = w.c.localDenyGen()
	w.de.mu.Lock()
	before := len(w.de.sentPing)
	w.de.startDiscoPingLocked(epAddr{ap: formalLocalAddr}, mono.Now(), pingDiscovery, 0, nil)
	sent := len(w.de.sentPing) > before
	w.de.mu.Unlock()
	if !sent {
		return "skip"
	}
	w.pingedDenied = w.pingedDenied || denied
	return "ping"
}

// startTrain sends a train of one datagram more than a batch holds, so it takes
// two batches if the socket declines to send it as one message.
func (w *sendWorld) startTrain(addr string) {
	now := mono.Now()
	w.de.mu.Lock()
	w.de.bestAddr = addrQuality{ap: formalAddr(addr)}
	w.de.bestAddrAt = now
	w.de.trustBestAddrUntil = now.Add(trustUDPAddrDuration)
	w.de.mu.Unlock()

	const size = 8
	train := make([]byte, size*(batching.MaximumWriteBatchSize+1))
	for i := range batching.MaximumWriteBatchSize + 1 {
		train[i*size] = byte(1 + i/batching.MaximumWriteBatchSize)
	}
	w.marks, w.trainRest = pendingMarks, "idle"
	w.trainGen = w.c.localDenyGen()
	go func() { w.trainDone <- w.c.SendSegments(train, size, w.de) }()
}

// held returns the write a sender has in flight. A call is made only in a state
// that has one.
func (w *sendWorld) held(kind writeKind) *heldWrite {
	local, train, _ := w.writes.current()
	if kind == heldDatagram {
		return local
	}
	return train
}

func (w *sendWorld) answerLocal(err error) {
	w.writes.reply(w.held(heldDatagram), writeAnswer{sent: true, err: err})
}

func (w *sendWorld) answerTrain(a writeAnswer) { w.writes.reply(w.held(heldBatch), a) }

// delivered marks what the held write of the train carries as gone out.
func (w *sendWorld) delivered() {
	held := w.held(heldBatch)
	if held.kind == heldMessage {
		w.marks = [2]string{"completed", "completed"}
		return
	}
	w.marks[held.batch-1] = "completed"
}

// partly marks what the held write of the train carries as gone out in part.
func (w *sendWorld) partly() {
	held := w.held(heldBatch)
	if held.kind == heldMessage {
		w.marks = [2]string{"partial", "partial"}
		return
	}
	w.marks[held.batch-1] = "partial"
}

// writeFailure is how a held write fails, and whether the rebind it may ask for
// is throttled: it follows another too closely.
type writeFailure struct {
	errno     syscall.Errno
	throttled bool
}

// failWrite answers a held write on the current socket with a failure and
// reports whether magicsock rebinds for it.
func (w *sendWorld) failWrite(kind writeKind, failure writeFailure) string {
	held := w.held(kind)
	gen := w.trainGen
	if kind == heldDatagram {
		gen = w.localGen
	}
	stale := gen != w.c.localDenyGen()
	denied := w.c.LocalSendDenied()
	var last time.Time
	if failure.throttled {
		last = time.Now()
	}
	w.c.lastErrRebind.Store(last)
	before := metricRebindCalls.Value()
	w.writes.reply(held, writeAnswer{sent: true, err: sendFailure(failure.errno)})
	synctest.Wait()
	rebound := metricRebindCalls.Value() != before
	if stale && failure.errno == syscall.EPERM && held.addr == formalLocalAddr &&
		(rebound || (w.c.LocalSendDenied() && !denied)) {
		w.staleDenial = true
	}
	if rebound {
		return "rebind"
	}
	return "norebind"
}

// gsoOffAnswer is what a socket returns after it turned UDP GSO off: retryErr
// is the result of the send it then made without it.
func gsoOffAnswer(retryErr error) writeAnswer {
	return writeAnswer{sent: true, err: neterror.ErrUDPGSODisabled{OnLaddr: "test", RetryErr: retryErr}}
}

// sendCall is one step of the model as a call on the real code.
type sendCall struct {
	event   string // the step's name and parameters, as TLC prints them
	enabled func(sendState) bool
	run     func(*sendWorld) string // returns what it did about a ping or a rebind, or "-"
}

// partialRetry is the step that makes again a write of which part had left.
const partialRetry = `"BatchFailedOnReplacedSocket","t1","partial"`

func sendCalls() []sendCall {
	localIdle := func(s sendState) bool { return s.localState == "idle" }
	localHeld := func(s sendState) bool { return s.localState == "sending" }
	localOnCurrent := func(s sendState) bool { return localHeld(s) && !s.localReplaced }
	localOnReplaced := func(s sendState) bool { return localHeld(s) && s.localReplaced }
	trainResting := func(s sendState) bool { return s.trainState != "offer" && s.trainState != "batch" }
	trainHeld := func(s sendState) bool { return !trainResting(s) }
	trainOffered := func(s sendState) bool { return s.trainState == "offer" }
	trainOnCurrent := func(s sendState) bool { return trainHeld(s) && !s.trainReplaced }
	trainOnReplaced := func(s sendState) bool { return trainHeld(s) && s.trainReplaced }
	always := func(sendState) bool { return true }

	calls := []sendCall{
		{`"SenderStartLocal","l1"`, localIdle, func(w *sendWorld) string { w.startLocal(); return "-" }},
		{`"DiscoPingLocal","l1"`, localIdle, (*sendWorld).ping},
		{`"SenderLocalOK","l1"`, localHeld, func(w *sendWorld) string { w.answerLocal(nil); return "-" }},
		{`"SenderLocalEPERM","l1"`, localOnCurrent, func(w *sendWorld) string {
			return w.failWrite(heldDatagram, writeFailure{errno: syscall.EPERM})
		}},
		{`"SenderLocalRetry","l1"`, localOnReplaced, func(w *sendWorld) string {
			w.answerLocal(sendFailure(syscall.EPIPE))
			return "-"
		}},
		{`"TrainDeclined","t1"`, trainOffered, func(w *sendWorld) string {
			w.trainGen = w.c.localDenyGen()
			w.answerTrain(writeAnswer{})
			return "-"
		}},
		{`"BatchSendOK","t1"`, trainHeld, func(w *sendWorld) string {
			w.delivered()
			w.answerTrain(writeAnswer{sent: true})
			return "-"
		}},
		{`"BatchGSODisableNilErr","t1"`, trainHeld, func(w *sendWorld) string {
			w.delivered()
			w.answerTrain(gsoOffAnswer(nil))
			return "-"
		}},
		{`"BatchEINVALPartialPrefixFail","t1"`, trainOnCurrent, func(w *sendWorld) string {
			return w.failWrite(heldBatch, writeFailure{errno: syscall.EINVAL})
		}},
		{`"BatchGSODisableWithErr","t1"`, trainOnCurrent, func(w *sendWorld) string {
			w.c.lastErrRebind.Store(time.Time{})
			w.answerTrain(gsoOffAnswer(sendFailure(syscall.EPERM)))
			return "-"
		}},
		{`"ClearDenial"`, always, func(w *sendWorld) string { w.c.ClearLocalSendDenied(); return "-" }},
		{`"RebindSocket"`, always, func(w *sendWorld) string {
			if err := w.c.rebind(keepCurrentPort); err != nil {
				return err.Error()
			}
			return "-"
		}},
	}
	for _, addr := range []string{"local", "public"} {
		calls = append(calls, sendCall{
			fmt.Sprintf(`"SenderStartTrain","t1",%q`, addr), trainResting,
			func(w *sendWorld) string { w.startTrain(addr); return "-" },
		})
	}
	failures := []struct {
		name string
		how  writeFailure
	}{
		{"eperm", writeFailure{errno: syscall.EPERM}},
		{"eperm", writeFailure{errno: syscall.EPERM, throttled: true}},
		{"epipe", writeFailure{errno: syscall.EPIPE}},
		{"epipe", writeFailure{errno: syscall.EPIPE, throttled: true}},
		{"other", writeFailure{errno: syscall.ENOBUFS}},
	}
	for _, f := range failures {
		params := fmt.Sprintf("%q,%s", f.name, tlaBool(f.how.throttled))
		calls = append(calls, sendCall{
			`"BatchSendError","t1",` + params, trainOnCurrent,
			func(w *sendWorld) string { return w.failWrite(heldBatch, f.how) },
		})
		if f.name != "eperm" { // SenderLocalEPERM is the local sender's
			calls = append(calls, sendCall{
				`"SenderLocalError","l1",` + params, localOnCurrent,
				func(w *sendWorld) string { return w.failWrite(heldDatagram, f.how) },
			})
		}
	}
	// What had left when a write on a replaced socket failed, and the answer
	// that says so.
	replacedFailures := []struct {
		how    string
		answer writeAnswer
	}{
		{"eperm", writeAnswer{sent: true, err: sendFailure(syscall.EPERM)}},
		{"partial", writeAnswer{sent: true, err: sendFailure(syscall.EINVAL)}},
		{"gso", gsoOffAnswer(sendFailure(syscall.EPIPE))},
	}
	for _, f := range replacedFailures {
		calls = append(calls, sendCall{
			fmt.Sprintf(`"BatchFailedOnReplacedSocket","t1",%q`, f.how), trainOnReplaced,
			func(w *sendWorld) string {
				if f.how != "eperm" {
					w.partly()
				}
				w.c.lastErrRebind.Store(time.Time{})
				w.answerTrain(f.answer)
				return "-"
			},
		})
	}
	return calls
}

// apply makes call and waits until every send is at rest or in a write.
func (w *sendWorld) apply(call sendCall) (said string) {
	before := metricRebindCalls.Value()
	said = call.run(w)
	synctest.Wait()
	w.settle()
	if said != "rebind" && metricRebindCalls.Value() != before {
		said += " with a rebind"
	}
	return said
}

// runSendPath makes the calls of path on a new Conn. It returns the state they
// reach and what the last one did about a ping or a rebind.
func runSendPath(t *testing.T, calls []sendCall, path []int) (reached sendState, said string) {
	t.Helper()
	var err error
	synctest.Test(t, func(t *testing.T) {
		w := newSendWorld(t)
		for _, i := range path {
			said = w.apply(calls[i])
		}
		reached, err = w.observe()
	})
	if err != nil {
		t.Fatalf("after %s: %v", sendPathString(calls, path), err)
	}
	return reached, said
}

func sendPathString(calls []sendCall, path []int) string {
	events := make([]string, 0, len(path))
	for _, i := range path {
		events = append(events, "<<"+calls[i].event+">>")
	}
	return "Init " + strings.Join(events, " ")
}

// TLC lays a long tuple out over several lines, with a space inside its opening
// and closing marks.
var (
	sendEdgeBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	sendEdgeEnd   = regexp.MustCompile(`"END"\s*>>`)
	sendGraphDone = regexp.MustCompile(
		`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.`,
	)
)

// tupleParts splits a tuple as TLC prints it, without spaces, at its own commas.
func tupleParts(s string) []string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "<<"), ">>")
	var parts []string
	depth, start := 0, 0
	for i := range len(s) {
		switch {
		case strings.HasPrefix(s[i:], "<<"):
			depth++
		case strings.HasPrefix(s[i:], ">>"):
			depth--
		case s[i] == ',' && depth == 0:
			parts = append(parts, s[start:i])
			start = i + 1
		default: // any other byte belongs to the part it is in
		}
	}
	return append(parts, s[start:])
}

// readSendGraph reads TLC's edges into "state event" -> "next state said".
func readSendGraph(t *testing.T, file string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	done := sendGraphDone.FindStringSubmatch(text)
	if done == nil {
		t.Fatal("TLC did not finish the search")
	}
	generated, err := strconv.Atoi(done[1])
	if err != nil {
		t.Fatal(err)
	}
	edges := map[string]string{}
	read := 0
	for _, chunk := range sendEdgeBegin.Split(text, -1)[1:] {
		end := sendEdgeEnd.FindStringIndex(chunk)
		if end == nil {
			t.Fatalf("an edge has no end: %.200s", chunk)
		}
		// No string in an edge holds a space.
		edge := strings.Join(strings.Fields(`<<"EDGE",`+chunk[:end[1]]), "")
		parts := tupleParts(edge)
		if len(parts) != 5 {
			t.Fatalf("cannot read the edge %s", edge)
		}
		event := tupleParts(parts[2])
		said := strings.Trim(event[len(event)-1], `"`)
		from := parts[1] + " " + strings.Join(event[:len(event)-1], ",")
		if _, twice := edges[from]; twice {
			t.Fatalf("the model has two edges from %s", from)
		}
		edges[from] = parts[3] + " " + said
		read++
	}
	// The model has one initial state, which no edge generates.
	if read != generated-1 {
		t.Fatalf("printed edges read: %d, want %d", read, generated-1)
	}
	return edges
}

// accountForFields fails on a field of typ that known does not name, and on a
// name in known that typ no longer has.
func accountForFields(t *testing.T, typ reflect.Type, known map[string]string) {
	t.Helper()
	for field := range typ.Fields() {
		if _, ok := known[field.Name]; !ok {
			t.Errorf("%s has the field %s, which the replay does not account for", typ, field.Name)
		}
	}
	for name := range known {
		if _, ok := typ.FieldByName(name); !ok {
			t.Errorf("%s has no field %s any more", typ, name)
		}
	}
}

// TestMagicsockSendReplay walks every state the calls can reach from a new
// Conn. In each state the code and the model must allow the same calls, and
// each call must do the same and lead to the same state.
func TestMagicsockSendReplay(t *testing.T) {
	graph := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if graph == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh in shunpike runs this test")
	}
	accountForFields(t, reflect.TypeFor[RebindingUDPConn](), map[string]string{
		"groupAtomic": "the sockets: a write is replaced when its socket is not the current one",
		"rcvBuf":      "receive only",
		"mu":          "lock",
		"group":       "the sockets, as groupAtomic holds them",
		"port":        "which port the sockets bind, the same for every send",
	})
	if t.Failed() {
		return
	}
	edges := readSendGraph(t, graph)
	calls := sendCalls()

	initial, _ := runSendPath(t, calls, nil)
	paths := map[sendState][]int{initial: nil}
	queue := []sendState{initial}
	replayed, retriedPartOfOffer := 0, false
	for head := 0; head < len(queue); head++ {
		from := queue[head]
		path := paths[from]
		for i, call := range calls {
			if !call.enabled(from) {
				continue
			}
			next := append(slices.Clip(path), i)
			to, said := runSendPath(t, calls, next)
			at := from.String() + " " + call.event
			want, ok := edges[at]
			if !ok {
				t.Fatalf("after %s the code takes %s, and the model has no such step from %s",
					sendPathString(calls, path), call.event, from)
			}
			if got := to.String() + " " + said; got != want {
				t.Fatalf("after %s, %s:\ncode  %s\nmodel %s", sendPathString(calls, path), call.event, got, want)
			}
			delete(edges, at)
			replayed++
			retriedPartOfOffer = retriedPartOfOffer || (from.trainState == "offer" && call.event == partialRetry)
			if _, seen := paths[to]; !seen {
				paths[to] = next
				queue = append(queue, to)
			}
		}
	}
	t.Logf("replayed %d edges over %d states", replayed, len(queue))
	// "gso" leads to the same state as "partial", so only the step's name shows
	// that this retry was made.
	if !retriedPartOfOffer {
		t.Error("no step retries a partly sent train on a replaced socket")
	}
	for at, to := range edges {
		t.Fatalf("the model takes %d steps the code does not, such as %s -> %s", len(edges), at, to)
	}
}
