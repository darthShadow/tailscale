// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_exitnodehealth && !ts_omit_health && !ts_omit_useexitnode

package magicsock

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/wgint"
)

func TestExitNodeReportLockBoundary(t *testing.T) {
	c := newTestConn(t)
	de := &endpoint{c: c, publicKey: key.NewNode().Public(), heartbeatDisabled: true}
	locked, outside := 0, 0
	restore := HookExitNodeHeartbeatStateLocked.SetForTest(func(*Conn, key.NodePublic, mono.Time, bool, bool, time.Duration) {
		if de.mu.TryLock() {
			de.mu.Unlock() // +checklocksignore: runs only when TryLock took mu
			t.Error("heartbeat state reported without endpoint lock")
		}
		locked++
	})
	defer restore()
	restoreOutside := HookExitNodeCheckResponsiveness.SetForTest(func(conn *Conn, k key.NodePublic, getPeer func(key.NodePublic) (wgint.Peer, bool)) {
		conn.mu.Lock()
		de.mu.Lock()
		de.mu.Unlock()
		conn.mu.Unlock()
		outside++
	})
	defer restoreOutside()
	// Exercise the real deferred callbacks, including the early-return paths.
	de.heartbeat()
	de.heartbeatForLifetime()
	if locked != 2 || outside != 2 {
		t.Fatal("split reports were not delivered")
	}
	if de.heartBeatTimer != nil || len(de.sentPing) != 0 || !de.lastSendAny.IsZero() {
		t.Fatal("reports created work or traffic")
	}
}

// A heartbeat whose timer was replaced before it took the endpoint lock does
// nothing at all: no ping, no new timer and no exit node report.
func TestDirectPathProbeStaleHeartbeat(t *testing.T) {
	recoveryTestTimeouts(t)
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recoveryTestClock()
				_, de, _ := recoveryTestEndpoint(t, enabled)
				reports := 0
				restore := HookExitNodeHeartbeatStateLocked.SetForTest(
					func(*Conn, key.NodePublic, mono.Time, bool, bool, time.Duration) { reports++ },
				)
				defer restore()
				restoreOutside := HookExitNodeCheckResponsiveness.SetForTest(
					func(*Conn, key.NodePublic, func(key.NodePublic) (wgint.Peer, bool)) { reports++ },
				)
				defer restoreOutside()
				de.mu.Lock()
				de.lastSendExt = mono.Now()
				de.armHeartbeatLocked(time.Hour)
				stale := de.heartbeatGen
				de.armHeartbeatLocked(time.Hour)
				current := de.heartBeatTimer
				de.mu.Unlock()

				de.runHeartbeat(stale)
				synctest.Wait()

				de.mu.Lock()
				defer de.mu.Unlock()
				if len(de.sentPing) != 0 || de.heartBeatTimer != current || reports != 0 {
					t.Errorf("stale heartbeat: pings=%d timer replaced=%t reports=%d, want 0, false, 0",
						len(de.sentPing), de.heartBeatTimer != current, reports)
				}
				de.stopHeartbeatLocked()
			})
		})
	}
}
