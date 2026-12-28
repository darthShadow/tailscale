// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package magicsock

import (
	"cmp"

	"golang.org/x/sys/unix"

	"tailscale.com/net/sockopts"
	"tailscale.com/types/nettype"
)

// grantedReceiveBuffer returns the size of pconn's receive buffer as the kernel
// reports it: the size it granted, which can differ from the size asked for.
// Linux reports twice the size it makes usable for data, as its bookkeeping
// shares the buffer. It returns 0, unknown, for a conn with no socket.
func grantedReceiveBuffer(pconn nettype.PacketConn) int {
	raw, err := sockopts.RawConn(pconn)
	if err != nil {
		return 0
	}
	var size int
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		size, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	})
	if cmp.Or(err, sockErr) != nil {
		return 0
	}
	return size
}
