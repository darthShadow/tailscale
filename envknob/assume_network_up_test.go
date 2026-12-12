// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package envknob

import (
	"os"
	"strconv"
	"testing"
)

// TestAssumeNetworkUpIsReadOnce checks that AssumeNetworkUp, which magicsock
// calls for every packet it sends, reads its variable once and follows Setenv.
func TestAssumeNetworkUpIsReadOnce(t *testing.T) {
	const name = "TS_ASSUME_NETWORK_UP_FOR_TEST"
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
