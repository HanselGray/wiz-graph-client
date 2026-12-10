// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package main

import "syscall"

// termGet is the request that reads the terminal attributes.
const termGet = uintptr(syscall.TIOCGETA)
