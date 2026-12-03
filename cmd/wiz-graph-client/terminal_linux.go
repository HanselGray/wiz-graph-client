//go:build linux

package main

import "syscall"

// termGet is the request that reads the terminal attributes.
const termGet = uintptr(syscall.TCGETS)
