// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

// An unrecoverable fault prints the faulting goroutine's stack and exits with status 2.  The
// controls that make that tolerable are that frames print argument words and not string contents, and that no panic value
// carries a token.  This test checks that on the real transport: a canary access token is on a live request's Authorization
// header (and, in one mode, passed to the forced refresh as the stale token), then the process dies of a fatal runtime error or
// of a panic on a goroutine nobody can recover, and the child's stdout and stderr must hold exactly the accepted shape.
//
// The child is this test binary re-executed with WIZ_FAULT_CHILD set; the fake Wiz endpoint is the one testutil.Main already
// started, so the request goes through the real netio sink and the real transport.  No hook exists in production code.

var faultOverflowSink int

//go:noinline
func faultOverflow(n int) int {
	if n < 0 { // never true; keeps the recursion conditional for staticcheck
		return n
	}
	faultOverflowSink += n
	return faultOverflow(n+1) + 1
}

const faultChildEnv = "WIZ_FAULT_CHILD"

// TestFaultChildBody is the child.  It only runs when the parent sets WIZ_FAULT_CHILD; otherwise it skips.
func TestFaultChildBody(t *testing.T) {
	mode := os.Getenv(faultChildEnv)
	if mode == "" {
		t.Skip("runs only as the child of the fault tests")
	}
	canary := os.Getenv("WIZ_FAULT_CANARY")
	if len(canary) < 16 {
		os.Exit(70)
	}
	testutil.NewHome(t)        // config.json routes this process through the fake
	debug.SetTraceback("none") // what cmd/wiz-graph-client main does; it cannot lower the default level (traceback_test.go in internal/config)
	debug.SetMaxStack(1 << 20)
	token := "eyJhbGciOiJub25lIn0.eyJhIjoxfQ." + canary
	k := newTok()
	k.tokens[0] = token
	live := func(r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			os.Exit(71) // the canary was not on the request: the test would prove nothing
		}
	}
	testutil.Default.Reset()
	switch mode {
	case "fatal-with-live-request": // the request is in flight, the handler goroutine overflows its stack
		testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) { live(r); faultOverflow(0) })
	case "fatal-with-token-argument": // 401, then the forced refresh runs on the caller's stack with the stale token as an argument
		testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
			live(r)
			testutil.JSON(w, 401, map[string]any{"e": 1})
		})
		k.refreshFn = func() error { faultOverflow(0); return nil }
	case "foreign-goroutine-panic": // a goroutine the caller did not start panics with the request in hand
		testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
			live(r)
			go func() { panic(r) }()
			select {}
		})
	case "leak-control": // a panic value that DOES carry the token: the check below must catch it
		testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
			live(r)
			go func() { panic("leaked " + r.Header.Get("Authorization")) }()
			select {}
		})
	default:
		os.Exit(72)
	}
	tr := New(k, func() (string, error) { return apiURL, nil }, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	_, _ = tr.Gql(ctx, "{ a }", nil, nil)
	os.Exit(73) // the fault never happened
}

var goroutineHeader = regexp.MustCompile(`(?m)^goroutine \d+ `)

// runFault runs one child and returns its exit status, stdout and stderr.
func runFault(t *testing.T, mode, canary string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFaultChildBody$", "-test.timeout=80s")
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOTRACEBACK=") && !strings.HasPrefix(kv, "GODEBUG=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env, faultChildEnv+"="+mode, "WIZ_FAULT_CANARY="+canary)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("%s: the child was expected to die with a status, got %v", mode, err)
	}
	return ee.ExitCode(), stdout.String(), stderr.String()
}

// faultProblems is the acceptance check on a dead child's streams.
// maxHeaders is how many goroutine headers stderr may hold; -1 means no limit (see TestUnrecoverableFaults...).
func faultProblems(status int, stdout, stderr, canary string, maxHeaders int) []string {
	var out []string
	if status != 2 {
		out = append(out, "exit status is not 2")
	}
	if n := len(goroutineHeader.FindAllString(stderr, -1)); maxHeaders >= 0 && n > maxHeaders {
		out = append(out, "more than one goroutine header on stderr")
	}
	for _, s := range []struct{ name, text string }{{"stdout", stdout}, {"stderr", stderr}} {
		for _, needle := range []string{canary, canary[:12], "Bearer eyJ"} {
			if strings.Contains(s.text, needle) {
				out = append(out, "token bytes on "+s.name)
				break
			}
		}
	}
	return out
}

func newCanary(t *testing.T) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "CANARY" + hex.EncodeToString(b)
}

// What the runtime prints differs by kind of fault, and the test pins both shapes.
//   - A panic on a goroutine nobody recovers prints that goroutine only (level single): at most one goroutine header.
//   - A runtime throw (stack overflow, out of memory) is different.  runtime.gotraceback (runtime1.go) sets all=true and
//     level=2 for every throw of that class whatever SetTraceback or GOTRACEBACK say, so the dump holds EVERY goroutine,
//     runtime goroutines included, with runtime frames.  (A concurrent map write is a user throw, fatal(), and prints one
//     goroutine.)  So "at most one goroutine header" cannot hold for every fatal error, and no control can promise it.  The
//     first header is still the faulting goroutine, and what the binary does depend on
//     (frames print argument words, not string contents) is asserted below: no canary byte anywhere.
func TestUnrecoverableFaultsLeakNoTokenAndPrintTheExpectedShape(t *testing.T) {
	for _, c := range []struct {
		mode       string
		maxHeaders int
	}{{"fatal-with-live-request", -1}, {"fatal-with-token-argument", -1}, {"foreign-goroutine-panic", 1}} {
		t.Run(c.mode, func(t *testing.T) {
			canary := newCanary(t)
			status, stdout, stderr := runFault(t, c.mode, canary)
			if p := faultProblems(status, stdout, stderr, canary, c.maxHeaders); len(p) > 0 {
				t.Errorf("%v\nstdout: %q\nstderr:\n%s", p, stdout, strings.ReplaceAll(stderr, canary, "<CANARY>"))
			}
			heads := goroutineHeader.FindAllString(stderr, -1)
			if len(heads) == 0 {
				t.Fatalf("no goroutine header at all: the fault did not print the runtime's dump, so the test no longer measures it:\n%s", stderr)
			}
			if first := strings.SplitN(stderr[goroutineHeader.FindStringIndex(stderr)[0]:], "\n", 2)[0]; !strings.Contains(first, "[running]") {
				t.Errorf("the first goroutine printed is not the faulting one")
			}
			// Documented limit, not a control: if a Go release stops dumping every goroutine on a fatal error, update the README.
			if c.maxHeaders < 0 && len(heads) < 2 {
				t.Errorf("a fatal runtime error now prints one goroutine only (%d): the documented limit is lifted; update the README", len(heads))
			}
		})
	}
}

// The check must be able to fail: a panic value that carries the Authorization header has to be caught.
func TestTheFaultCheckCatchesALeakedToken(t *testing.T) {
	canary := newCanary(t)
	status, stdout, stderr := runFault(t, "leak-control", canary)
	if status != 2 {
		t.Fatalf("control child exited %d", status)
	}
	p := faultProblems(status, stdout, stderr, canary, 1)
	if len(p) != 1 || p[0] != "token bytes on stderr" {
		t.Fatalf("the check did not flag the seeded leak: %v", p)
	}
}
