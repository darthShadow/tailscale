// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

// DirectPathFunc runs inside the pong handler, after the best address is set
// and with the Conn and endpoint locks held, and it gets the validated address
// and the disco key. Every status reader takes the Conn lock, so none can see
// the new address before the function returns.
func TestDirectPathValidatedRunsInsideThePongHandler(t *testing.T) {
	recoveryTestTimeouts(t)
	synctest.Test(t, func(t *testing.T) {
		recoveryTestClock()
		newAddr := netip.MustParseAddrPort("192.0.2.2:5678")
		var (
			c           *Conn
			de          *endpoint
			got         validatedPath
			bestInHook  netip.AddrPort
			entered     = make(chan struct{})
			release     = make(chan struct{})
			releaseOnce = sync.OnceFunc(func() { close(release) })
			handlerDone = make(chan bool, 1)
		)
		defer releaseOnce()
		c, de = recoveryTestEndpointFunc(t, true, func(peer key.NodePublic, p DirectPath) {
			if !p.Changed {
				return // the removal clear at Close, not the pong under test
			}
			got, bestInHook = validatedPath{peer, p.Addr, p.Disco}, de.bestAddr.ap
			close(entered)
			<-release // hold the handler here, as a slow hook would
		})
		// The old address's trust has ended and a pong arrives from the new
		// one: a NAT port change.
		now := mono.Now()
		de.mu.Lock()
		de.trustBestAddrUntil = now.Add(-time.Second)
		de.endpointState[newAddr] = &endpointState{}
		de.mu.Unlock()
		time.Sleep(50 * time.Millisecond)

		go func() { handlerDone <- recoveryTestDeliverPong(de, newAddr, now) }()
		synctest.Wait() // every goroutine is blocked: the hook on release, or the handler's result
		select {
		case <-entered:
		default:
			t.Fatal("the hook did not run")
		}
		select {
		case <-handlerDone:
			t.Fatal("the pong handler returned while the hook was still running: the hook is asynchronous")
		default:
		}
		for name, mu := range map[string]interface {
			TryLock() bool
			Unlock()
		}{"Conn": &c.mu, "endpoint": &de.mu} {
			if mu.TryLock() {
				mu.Unlock()
				t.Errorf("the %s lock was free while the hook ran, so a status reader could run", name)
			}
		}
		if want := (validatedPath{de.publicKey, newAddr, recoveryTestDisco}); got != want {
			t.Errorf("hook arguments %+v, want %+v", got, want)
		}
		if bestInHook != newAddr {
			t.Errorf("best address inside the hook = %v, want %v already set", bestInHook, newAddr)
		}
		releaseOnce()
		if !<-handlerDone {
			t.Error("the pong did not match its sent ping")
		}
	})
}
