// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package envknob

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// restoreKnobAfter puts the named variable, and the knob registered for it,
// back as they were once the test ends.
func restoreKnobAfter(t *testing.T, name string) {
	t.Helper()
	orig, wasSet := os.LookupEnv(name)
	t.Cleanup(func() {
		if wasSet {
			Setenv(name, orig)
		} else {
			Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Error(err)
			}
		}
	})
}

// TestAssumeNetworkUpIsReadOnce checks that AssumeNetworkUp, which magicsock
// calls for every packet it sends, reads its variable once and follows Setenv.
func TestAssumeNetworkUpIsReadOnce(t *testing.T) {
	const name = "TS_ASSUME_NETWORK_UP_FOR_TEST"
	restoreKnobAfter(t, name)

	first := AssumeNetworkUp()

	// A change that bypasses Setenv is not seen: the value was read once.
	t.Setenv(name, strconv.FormatBool(!first))
	if got := AssumeNetworkUp(); got != first {
		t.Errorf("AssumeNetworkUp() = %v after t.Setenv(%q, %v); it read the variable again, want the first value %v",
			got, name, !first, first)
	}

	// Setenv updates the value, as for every other registered knob.
	for _, want := range []bool{true, false, true} {
		Setenv(name, strconv.FormatBool(want))
		if got := AssumeNetworkUp(); got != want {
			t.Errorf("AssumeNetworkUp() = %v after Setenv(%q, %v), want %v", got, name, want, want)
		}
	}
}

// TestAssumeNetworkUpSequences runs every sequence of five steps, each a change
// of the variable or a new registration of the knob. After each step both
// AssumeNetworkUp and the last registered reader hold what Setenv last set.
func TestAssumeNetworkUpSequences(t *testing.T) {
	const name = "TS_ASSUME_NETWORK_UP_FOR_TEST"
	restoreKnobAfter(t, name)

	var want bool
	var reader func() bool
	setenv := func(val string, to bool) func() {
		return func() {
			Setenv(name, val)
			want = to
		}
	}
	unsetenv := func() {
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	steps := []struct {
		name string
		run  func()
	}{
		{"Setenv true", setenv("true", true)},
		{"Setenv false", setenv("false", false)},
		{"Setenv empty", setenv("", false)},
		// t.Setenv and os.Unsetenv change the variable without going through
		// Setenv, so they leave the knob as it is.
		{"t.Setenv true", func() { t.Setenv(name, "true") }},
		{"t.Setenv false", func() { t.Setenv(name, "false") }},
		{"os.Unsetenv", unsetenv},
		{"RegisterBool", func() { reader = RegisterBool(name) }},
	}

	const length = 5
	sequences := 1
	for range length {
		sequences *= len(steps)
	}
	var ran []string
	for seq := range sequences {
		setenv("false", false)()
		reader = AssumeNetworkUp
		ran = ran[:0]
		for i, rest := 0, sequences/len(steps); i < length; i, rest = i+1, rest/len(steps) {
			step := steps[seq/rest%len(steps)]
			step.run()
			ran = append(ran, step.name)
			if got := AssumeNetworkUp(); got != want {
				t.Fatalf("after %s: AssumeNetworkUp() = %t, want %t", strings.Join(ran, ", "), got, want)
			}
			if got := reader(); got != want {
				t.Fatalf("after %s: the registered reader = %t, want %t", strings.Join(ran, ", "), got, want)
			}
		}
	}
}
