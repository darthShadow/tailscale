// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
)

// goosAndroid is [runtime.GOOS] on Android, which gates sends to the local
// network behind a permission.
const goosAndroid = "android"

// isLocalNetworkAddr reports whether a is an address that a platform's
// local-network permission guards: private IPv4 (RFC 1918), the carrier-grade
// NAT range, unique local IPv6, link-local unicast, and an IPv6 address on a
// directly connected network (see isOnLink). Loopback is not.
func (c *Conn) isLocalNetworkAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsPrivate() || a.IsLinkLocalUnicast() || tsaddr.CGNATRange().Contains(a) {
		return true
	}
	return a.Is6() && c.isOnLink(a)
}

// isOnLink reports whether a is inside a prefix of an interface that is up and
// is neither loopback nor a VPN's, in the network monitor's current list.
func (c *Conn) isOnLink(a netip.Addr) bool {
	if c.netMon == nil {
		return false
	}
	contains := func(p netip.Prefix) bool { return p.Bits() > 0 && p.Contains(a) }
	st := c.netMon.InterfaceState()
	for name, prefixes := range st.InterfaceIPs {
		i := st.Interface[name]
		if i.IsUp() && !i.IsLoopback() && !isVPNInterface(i) && slices.ContainsFunc(prefixes, contains) {
			return true
		}
	}
	return false
}

// isVPNInterface reports whether i, which must hold a net.Interface, is a VPN's:
// point-to-point, or named as Android names one. An interface list that a
// program supplies may carry no point-to-point flag.
func isVPNInterface(i netmon.Interface) bool {
	if i.Flags&net.FlagPointToPoint != 0 {
		return true
	}
	return slices.ContainsFunc([]string{"tun", "ppp", "ipsec"}, func(prefix string) bool {
		return strings.HasPrefix(i.Name, prefix)
	})
}

// permissionDenied reports whether err is the platform refusing a send for lack
// of its local-network permission.
func (c *Conn) permissionDenied(err error) bool {
	return c.gatesLocalNetwork && errors.Is(err, syscall.EPERM)
}

// localDenyGen returns the denial generation. A send loads it before it writes,
// and hands it to noteLocalSendDenied with the error.
func (c *Conn) localDenyGen() uint64 { return c.localDenied.Load() >> 1 }

// isLocalSendDenial reports whether err is the OS refusing a send to a, an
// address that the platform's local-network permission guards. A timeout, a
// lost packet, any other error and any other address are not.
func (c *Conn) isLocalSendDenial(a netip.Addr, err error) bool {
	// The error goes first: the address test reads the interface list.
	return err != nil && c.permissionDenied(err) && c.isLocalNetworkAddr(a)
}

// noteLocalSendDenied records that the OS refused a send to a with err, and
// reports whether it did. Only a permission denial to a local-network address
// counts; a timeout, a lost packet or any other error never does. gen is the
// denial generation the send loaded before it wrote: a clear since then ends
// the generation, so a denial from before the clear is reported as a denial
// (the caller must not rebind) but does not set the flag.
func (c *Conn) noteLocalSendDenied(gen uint64, a netip.Addr, err error) bool {
	if !c.isLocalSendDenial(a, err) {
		return false
	}
	if c.localDenied.CompareAndSwap(gen<<1, gen<<1|1) {
		c.logf("magicsock: the OS denied a send to the local network; " +
			"local candidates are skipped until the network changes")
	}
	return true
}

// LocalSendDenied reports whether the OS denied a send to a local-network
// address since the last rebind or ClearLocalSendDenied. While it is true,
// magicsock sends no discovery ping to a local-network candidate. Only Android
// reports such a denial.
func (c *Conn) LocalSendDenied() bool { return c.localDenied.Load()&1 == 1 }

// ClearLocalSendDenied forgets a denial and ends its generation, so the next
// send to a local-network candidate tries again and a send that was already in
// flight cannot set the flag afterwards. Call it when the network or the
// permission may have changed.
func (c *Conn) ClearLocalSendDenied() {
	for {
		w := c.localDenied.Load()
		if c.localDenied.CompareAndSwap(w, ((w>>1)+1)<<1) {
			return
		}
	}
}

// skipLocalCandidate reports whether ep is a direct local-network candidate
// that the OS has denied sends to.
func (c *Conn) skipLocalCandidate(ep epAddr) bool {
	return !ep.vni.IsSet() && c.LocalSendDenied() && c.isLocalNetworkAddr(ep.ap.Addr())
}

// maybeRebindOnSendError rebinds as maybeRebindOnWriteError does, except for a
// send the OS denied to a local-network address: a new socket gets the same
// answer, so the rebind and its re-STUN only disturb the paths that work.
func (c *Conn) maybeRebindOnSendError(gen uint64, a netip.Addr, err error) {
	if c.noteLocalSendDenied(gen, a, err) {
		return
	}
	c.maybeRebindOnWriteError(err)
}
