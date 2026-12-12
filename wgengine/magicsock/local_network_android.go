// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package magicsock

import (
	"errors"
	"syscall"
)

// isPermissionDenied reports whether err is Android refusing a send, as it
// does to a local-network address while the app lacks its local-network
// permission.
func isPermissionDenied(err error) bool { return errors.Is(err, syscall.EPERM) }
