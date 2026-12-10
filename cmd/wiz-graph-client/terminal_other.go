// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package main

// termGet is zero where there is no tty request to issue: isTerminal then answers "no terminal", and no interactive login starts.
const termGet = uintptr(0)
