// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package magicsock

import "tailscale.com/types/nettype"

// grantedReceiveBuffer returns 0, unknown, on a platform that is not Unix.
func grantedReceiveBuffer(nettype.PacketConn) int { return 0 }
