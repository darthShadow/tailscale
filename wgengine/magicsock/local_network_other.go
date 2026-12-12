// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package magicsock

// isPermissionDenied is false off Android: no other platform reports a
// local-network denial this way, and there an EPERM keeps its upstream
// meaning, a socket that a rebind heals.
func isPermissionDenied(err error) bool { return false }
