// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"syscall"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

// RefusedEnv are the Go runtime knobs the binary will not start with.  GODEBUG can switch on http2debug header
// logging (which prints the Authorization header) and re-enable older TLS and X.509 behaviour; GOTRACEBACK controls
// crash output and core dumps.
var RefusedEnv = []string{"GODEBUG", "GOTRACEBACK"}

// CheckRuntimeEnv refuses to run when GODEBUG or GOTRACEBACK is set to a non-empty value.  getenv is
// os.Getenv in production.
func CheckRuntimeEnv(getenv func(string) string) error {
	for _, name := range RefusedEnv {
		if getenv(name) != "" {
			return wizerr.New(wizerr.ConfigInvalid, name+" is set; refusing to run (it can expose request headers or "+
				"change TLS and crash behaviour). Unset it and retry")
		}
	}
	return nil
}

// DisableCoreDumps sets RLIMIT_CORE to 0 for this process.
func DisableCoreDumps() error {
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
}

// CoreLimit reports the current RLIMIT_CORE soft limit.
func CoreLimit() (uint64, error) {
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &r); err != nil {
		return 0, err
	}
	return uint64(r.Cur), nil
}

// Hardening applies the start-up checks: refuse GODEBUG and GOTRACEBACK, refuse a proxy or CA from the environment that config.json
// does not pin, then turn core dumps off.  (The
// debug.SetTraceback("none") call in cmd/wiz-graph-client main is not part of these controls; see the note there.)
func Hardening() error {
	if err := CheckRuntimeEnv(os.Getenv); err != nil {
		return err
	}
	if err := CheckNetworkEnv(os.Getenv); err != nil {
		return err
	}
	if err := DisableCoreDumps(); err != nil {
		return wizerr.New(wizerr.ConfigInvalid, "cannot disable core dumps; refusing to run")
	}
	return nil
}
