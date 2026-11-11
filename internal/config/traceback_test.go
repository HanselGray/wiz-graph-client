package config

import (
	"context"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// the review the fix: the review asked for debug.SetTraceback("none") so that an unrecoverable fault prints no
// goroutine dump.  The runtime does not allow that: SetTraceback only raises the level.  This test re-executes the test
// binary as a child that applies Hardening and then dies of an unrecovered panic in a goroutine, or of a stack overflow (a fatal
// runtime error that no recover can catch), and pins what actually happens, so a Go release that changes it is noticed.

func TestMain(m *testing.M) {
	switch os.Getenv("WIZ_TRACE_CHILD") {
	case "":
		os.Exit(m.Run())
	case "harden-panic", "plain-panic":
		if os.Getenv("WIZ_TRACE_CHILD") == "harden-panic" {
			debug.SetTraceback("none")
		}
		done := make(chan struct{})
		go func() { panic("injected panic in a goroutine") }()
		<-done
	case "harden-fatal", "plain-fatal":
		if os.Getenv("WIZ_TRACE_CHILD") == "harden-fatal" {
			debug.SetTraceback("none")
		}
		debug.SetMaxStack(1 << 20)
		overflow(0) // a stack overflow is a fatal runtime error, not a panic: nothing can recover it
	}
}

var overflowSink int

//go:noinline
func overflow(n int) int {
	if n < 0 { // never true; keeps the recursion conditional for staticcheck
		return n
	}
	overflowSink += n
	return overflow(n+1) + 1
}

func runChild(t *testing.T, mode string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOTRACEBACK=") && !strings.HasPrefix(kv, "GODEBUG=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, "WIZ_TRACE_CHILD="+mode)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("%s: the child was expected to die", mode)
	}
	return string(out)
}

func TestSetTracebackNoneCannotLowerTheDefaultLevel(t *testing.T) {
	for _, kind := range []string{"panic", "fatal"} {
		plain := runChild(t, "plain-"+kind)
		hardened := runChild(t, "harden-"+kind)
		if !strings.Contains(plain, "goroutine ") {
			t.Fatalf("control %s: the default runtime printed no goroutine dump:\n%s", kind, plain)
		}
		// Documented limit: the call has no effect on the default level.  If this assertion starts failing because the
		// dump is gone, the limit is lifted: update the Hardening comment, docs/g1-traceability.md and the README.
		if !strings.Contains(hardened, "goroutine ") {
			t.Errorf("%s: SetTraceback(\"none\") now suppresses the dump; update the documented limit:\n%s", kind, hardened)
		}
		// What can be pinned: the dump holds code locations and pointer words, no string contents of ours.
		if strings.Contains(hardened, "Bearer ") || strings.Contains(hardened, "access_token") {
			t.Errorf("%s: the dump carries token-shaped text:\n%s", kind, hardened)
		}
	}
}
