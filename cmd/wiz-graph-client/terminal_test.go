package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// the fix: isTerminal must be a real terminal test.  /dev/null is a character device and used to count as one.

func TestIsTerminalIsFalseForEverythingThatIsNotATerminal(t *testing.T) {
	devnullR, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnullR.Close()
	devnullW, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devnullW.Close()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	regular, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer regular.Close()
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	closed, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	cases := map[string]*os.File{"/dev/null read": devnullR, "/dev/null write": devnullW, "pipe read end": pr, "pipe write end": pw,
		"regular file": regular, "directory": dir, "closed file": closed, "nil": nil}
	if z, err := os.Open("/dev/zero"); err == nil {
		defer z.Close()
		cases["/dev/zero"] = z
	}
	for name, f := range cases {
		if isTerminal(f) {
			t.Errorf("%s counts as a terminal", name)
		}
	}
}

// The positive control: a pseudo-terminal master answers the same ioctl as a real terminal does, so the true branch is exercised
// without a controlling terminal (CI has none).  Skipped where no pty can be opened.
func TestIsTerminalIsTrueForAPseudoTerminal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the master device is /dev/ptmx on Linux only")
	}
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal available: %v", err)
	}
	defer m.Close()
	if !isTerminal(m) {
		t.Fatal("a pseudo-terminal is not recognised as a terminal")
	}
	if fi, err := m.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		t.Fatalf("control: ptmx should be a character device: %v %v", fi, err)
	}
}

// The in-process half of the the fix scenario: stdin is a *os.File on /dev/null.  isTerminal(stdin) is false, so the handler is not
// interactive whatever stderr is, and ensure-login with no token fails at once with AUTH_REQUIRED and sends nothing.
func TestBridgeEnsureLoginWithDevNullStdinNeverStartsADeviceLogin(t *testing.T) {
	clean(t)
	e := setup(t)
	_ = os.Remove(e.h.Cache)
	var requests int32
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		testutil.JSON(w, 200, map[string]any{"device_code": "DC", "verification_uri_complete": "https://app.wiz.io/d", "interval": 1, "expires_in": 30})
	})
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	var o, errb bytes.Buffer
	start := time.Now()
	st := run([]string{"bridge", "ensure-login"}, devnull, &o, &errb)
	if st != wizerr.ExitStatus(wizerr.AuthRequired) || !strings.Contains(o.String(), "AUTH_REQUIRED") || atomic.LoadInt32(&requests) != 0 || len(e.f.Requests()) != 0 || time.Since(start) > 5*time.Second {
		t.Fatalf("status %d stdout %q stderr %q requests %d after %s", st, o.String(), errb.String(), requests, time.Since(start))
	}
}

// The reader's scenario against the real binary (probe_tty.py): stdin AND stderr are /dev/null, no cached token, a fake identity
// provider that would answer a device-code request.  Before the fix: a device-code request and a wait for the whole device timeout.
// After: AUTH_REQUIRED at once and no request at all.
func TestBridgeEnsureLoginWithStdinAndStderrOnDevNullFailsAtOnceWithNoAuthRequest(t *testing.T) {
	e := setup(t)
	_ = os.Remove(e.h.Cache)
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		testutil.JSON(w, 200, map[string]any{"device_code": "DC", "verification_uri_complete": "https://app.wiz.io/d", "interval": 1, "expires_in": 30})
	})
	for name, stderr := range map[string]string{"stderr /dev/null": os.DevNull, "stderr a file": filepath.Join(t.TempDir(), "err")} {
		cmd := exec.Command(wizBin, "bridge", "ensure-login")
		cmd.Env = os.Environ()
		cmd.Stdin = nil // exec connects a nil Stdin to /dev/null
		var outb bytes.Buffer
		cmd.Stdout = &outb
		ef, err := os.OpenFile(stderr, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = ef
		start := time.Now()
		runErr := cmd.Run()
		_ = ef.Close()
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) || ee.ExitCode() != wizerr.ExitStatus(wizerr.AuthRequired) {
			t.Fatalf("%s: want exit %d, got %v", name, wizerr.ExitStatus(wizerr.AuthRequired), runErr)
		}
		var env struct {
			OK    bool `json:"ok"`
			Error struct {
				Code   string         `json:"code"`
				Detail map[string]any `json:"detail"`
			} `json:"error"`
		}
		if err := json.Unmarshal(outb.Bytes(), &env); err != nil || env.OK || env.Error.Code != "AUTH_REQUIRED" {
			t.Fatalf("%s: envelope %q (%v)", name, outb.String(), err)
		}
		if n := len(e.f.Requests()); n != 0 || time.Since(start) > 5*time.Second {
			t.Fatalf("%s: %d requests reached the fake after %s; an unattended caller must neither authorize nor wait", name, n, time.Since(start))
		}
	}
}
