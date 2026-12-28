// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

// Shunpike's formal/magicsock_send model names what a write on a batching socket
// can answer. TestPartialSendReplay drives the real send code through every
// short series of kernel answers, checks what each answer says left the socket,
// and requires the model to take the step for each kind of answer, a refusal
// with its error. It runs only from Shunpike's scripts/verify-formal.sh.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
)

// scriptedKernel answers the i-th sendmmsg call with choice[i] of the answers
// open to it, and accepts everything once choice is used up.
type scriptedKernel struct {
	choice []int
	open   []int // how many answers each call had
	left   [][]byte
}

// refusals are the errors the send code tells apart, and one it does not.
var refusals = []unix.Errno{unix.EIO, unix.EINVAL, unix.EPERM, unix.EPIPE}

func (*scriptedKernel) ReadBatch([]ipv6.Message, int) (int, error) { return 0, nil }

// WriteBatch takes every message, or the first few, or refuses the first one. As
// sendmmsg does, it reports an error only when it took nothing.
func (k *scriptedKernel) WriteBatch(msgs []ipv6.Message, _ int) (int, error) {
	call := len(k.open)
	answers := len(msgs) + len(refusals)
	k.open = append(k.open, answers)
	pick := 0
	if call < len(k.choice) {
		pick = k.choice[call]
	}
	if pick >= len(msgs) {
		return 0, &os.SyscallError{Syscall: "sendmmsg", Err: refusals[pick-len(msgs)]}
	}
	taken := len(msgs) - pick
	for _, m := range msgs[:taken] {
		b := slices.Concat(m.Buffers...)
		size := len(b)
		if data, _ := getDataFromControl(m.OOB, unix.SOL_UDP, unix.UDP_SEGMENT, 2); len(data) >= 2 {
			size = int(binary.NativeEndian.Uint16(data))
		}
		k.left = append(k.left, slices.Collect(slices.Chunk(b, max(size, 1)))...)
	}
	return taken, nil
}

// nextScript returns the script that follows the one k ran, or false after the
// last. Scripts differ in their first depth calls.
func (k *scriptedKernel) nextScript(depth int) ([]int, bool) {
	calls := min(len(k.open), depth)
	choice := make([]int, calls)
	copy(choice, k.choice)
	for i := calls - 1; i >= 0; i-- {
		if choice[i]+1 < k.open[i] {
			choice[i]++
			return choice[:i+1], true
		}
	}
	return nil, false
}

// times counts how often datagram left.
func (k *scriptedKernel) times(datagram []byte) (n int) {
	for _, d := range k.left {
		if bytes.Equal(d, datagram) {
			n++
		}
	}
	return n
}

// The model's event for each kind of answer, as the edges print it. magicsock
// tells a refusal apart by its error, whether or not part of the write had left.
const (
	stepSent     = `"BatchSendOK","t1"`
	stepGSOOff   = `"BatchGSODisableNilErr","t1"`
	stepGSOError = `"BatchGSODisableWithErr","t1"`
	stepEPERM    = `"BatchSendError","t1","eperm",FALSE`
	stepEPIPE    = `"BatchSendError","t1","epipe",FALSE`
	stepRefused  = `"BatchSendError","t1","other",FALSE`
	stepPartial  = `"BatchEINVALPartialPrefixFail","t1"`
	stepDeclined = `"TrainDeclined","t1"`
)

// The same refusal when the rebind it asks for is throttled, which the socket's
// answer does not say.
const stepEPIPEThrottled = `"BatchSendError","t1","epipe",TRUE`

func answerStep(sent bool, err error, left int) string {
	gsoOff, turnedOff := errors.AsType[neterror.ErrUDPGSODisabled](err)
	switch {
	case !sent:
		return stepDeclined
	case turnedOff && gsoOff.RetryErr == nil:
		return stepGSOOff
	case turnedOff:
		return stepGSOError
	case err == nil:
		return stepSent
	case errors.Is(err, unix.EPERM):
		return stepEPERM
	case errors.Is(err, unix.EPIPE):
		return stepEPIPE
	case left == 0:
		return stepRefused
	default:
		return stepPartial
	}
}

func TestPartialSendReplay(t *testing.T) {
	graph := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if graph == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh in shunpike runs this test")
	}
	// Every field is named with what it means for a send, so that a field added
	// later is looked at.
	known := map[string]string{
		"pc":                 "the socket, for its address in an error",
		"xpc":                "the kernel",
		"rxOffload":          "receive only",
		"txOffload":          "UDP GSO, on at the start of every script",
		"msgsPool":           "messages, reused from one script to the next",
		"rxqOverflowsMetric": "receive only",
		"neverGSOEqualTail":  "set in one of the shapes",
		"readOpMu":           "receive only",
		"rxqOverflows":       "receive only",
	}
	for field := range reflect.TypeFor[linuxBatchingConn]().Fields() {
		if _, ok := known[field.Name]; !ok {
			t.Errorf("linuxBatchingConn has the field %s, which the replay does not account for", field.Name)
		}
	}

	shapes := []struct {
		name  string
		lens  []int
		train bool // written with WriteSegmentsTo
		knob  bool // the sentinel-tail workaround is on
		gso   bool
	}{
		{name: "train", lens: []int{1000, 1000, 800}, train: true, gso: true},
		{name: "train, GSO off", lens: []int{1000, 1000, 800}, train: true},
		{name: "one message", lens: []int{1000, 1000, 800}, gso: true},
		{name: "two messages", lens: []int{500, 1000, 1000}, gso: true},
		{name: "sentinel tail", lens: slices.Repeat([]int{1000}, 8), knob: true, gso: true},
		{name: "datagrams", lens: []int{1000, 1000, 800}},
	}
	// Three calls reach a write, the write made without GSO, and a short write's
	// remainder.
	const depth = 3

	c := newSegmentsTestConn(t, &scriptedKernel{})
	seen := map[string]bool{}
	scripts, repeated := 0, 0
	for _, shape := range shapes {
		var train []byte
		var datagrams [][]byte
		for i, n := range shape.lens {
			d := bytes.Repeat([]byte{byte('a' + i)}, n)
			datagrams = append(datagrams, d)
			train = append(train, d...)
		}
		var knob atomic.Bool
		knob.Store(shape.knob)
		c.neverGSOEqualTail = &knob
		for choice, more := []int(nil), true; more; {
			kernel := &scriptedKernel{choice: choice}
			c.xpc = kernel
			c.txOffload.Store(shape.gso)
			scripts++

			sent := true
			var err error
			if shape.train {
				sent, err = c.WriteSegmentsTo(train, shape.lens[0], segmentsTestAddr)
			} else {
				buffs := make([][]byte, len(datagrams))
				for i, d := range datagrams {
					buffs[i] = append(make([]byte, packet.GeneveFixedHeaderLength), d...)
				}
				err = c.WriteBatchTo(buffs, segmentsTestAddr, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
			}

			step := answerStep(sent, err, len(kernel.left))
			seen[step] = true
			at := fmt.Sprintf("%s, kernel answers %v: %s (%v)", shape.name, choice, step, err)
			twice := false
			for i, d := range datagrams {
				switch n := kernel.times(d); {
				case (step == stepSent || step == stepGSOOff) && n == 0:
					t.Fatalf("%s: datagram %d is reported as sent and never left", at, i)
				case step == stepDeclined && n != 0:
					t.Fatalf("%s: datagram %d left a declined train", at, i)
				case step == stepSent && n > 1:
					t.Fatalf("%s: datagram %d left %d times with UDP GSO left on", at, i, n)
				case n > 1:
					twice = true
				default: // it left as often as the step allows
				}
			}
			if twice {
				repeated++
			}
			if turned := step == stepGSOOff || step == stepGSOError; turned && c.txOffload.Load() {
				t.Fatalf("%s: UDP GSO is still on", at)
			}
			choice, more = kernel.nextScript(depth)
		}
	}
	// The socket's own write without GSO starts again from the first datagram.
	t.Logf("%d scripts; in %d a write that turned UDP GSO off sent a datagram twice", scripts, repeated)

	data, err := os.ReadFile(graph)
	if err != nil {
		t.Fatal(err)
	}
	edges := strings.Join(strings.Fields(string(data)), "")
	takes := func(step string) {
		if !strings.Contains(edges, "<<"+step+",") {
			t.Errorf("the model takes no <<%s>> step", step)
		}
	}
	for _, step := range []string{
		stepSent, stepGSOOff, stepGSOError, stepEPERM, stepEPIPE, stepRefused, stepPartial, stepDeclined,
	} {
		if !seen[step] {
			t.Errorf("no script gets the socket to answer as <<%s>>", step)
		}
		takes(step)
	}
	takes(stepEPIPEThrottled)
}
