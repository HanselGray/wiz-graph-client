package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// The same command paths as main_test.go, driven in-process through run() so that statement coverage of cmd/wiz-graph-client is
// measured (a child process is not counted by `go test -cover`).

func do(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	st := run(args, strings.NewReader(stdin), &o, &e)
	return st, o.String(), e.String()
}

func clean(t *testing.T) {
	t.Helper()
	t.Setenv("GODEBUG", "")
	t.Setenv("GOTRACEBACK", "")
}

func TestInProcessVersionHelpAndUsage(t *testing.T) {
	clean(t)
	setup(t)
	if st, out, _ := do(t, "", "version"); st != 0 || !strings.Contains(out, "protocol: 1") {
		t.Fatalf("%d %q", st, out)
	}
	if st, out, _ := do(t, "", "help"); st != 0 || !strings.Contains(out, "usage: wiz-graph-client") {
		t.Fatalf("%d %q", st, out)
	}
	for _, args := range [][]string{{}, {"nope"}, {"query"}, {"query", "-f"}, {"query", "x"}, {"init"}, {"login", "--token", "x"}, {"bridge"}, {"query", "-f", "-", "--vars", "-"}} {
		if st, _, errs := do(t, "", args...); st != 2 || !strings.Contains(errs, "wiz-graph-client:") && !strings.Contains(errs, "usage") {
			t.Errorf("%v: %d %q", args, st, errs)
		}
	}
}

func TestInProcessInitAndQuery(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	if st, _, errs := do(t, "", "query", "-f", "/tmp/x.graphql"); st != wizerr.ExitStatus(wizerr.ConfigInvalid) || !strings.Contains(errs, "wiz-graph-client init --workspace") {
		t.Fatalf("%d %q", st, errs)
	}
	ws := t.TempDir()
	_ = os.MkdirAll(filepath.Join(ws, "reports", "d"), 0o755)
	if st, out, errs := do(t, "", "init", "--workspace", ws); st != 0 || !strings.Contains(out, "workspace root set") {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if st, _, _ := do(t, "", "init", "--workspace", "relative"); st != wizerr.ExitStatus(wizerr.ConfigInvalid) {
		t.Fatal(st)
	}
	q := filepath.Join(ws, "reports", "d", "q.graphql")
	v := filepath.Join(ws, "reports", "d", "v.json")
	_ = os.WriteFile(q, []byte("query($first:Int){ projects(first:$first){ totalCount } }"), 0o600)
	_ = os.WriteFile(v, []byte(`{"first":1}`), 0o600)
	st, out, errs := do(t, "", "query", "-f", q, "--vars", v)
	if st != 0 || errs != "" || !strings.Contains(out, `"totalCount": 7`) {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if st, out, _ := do(t, "{ projects { totalCount } }", "query", "-f", "-"); st != 0 || !strings.Contains(out, "projects") {
		t.Fatalf("%d %q", st, out)
	}
	if st, out, errs := do(t, "mutation { x }", "query", "-f", "-"); st != 3 || out != "" || !strings.Contains(errs, "READ_ONLY_REFUSED") {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if st, _, _ := do(t, "", "query", "-f", filepath.Join(ws, "outside.graphql")); st != wizerr.ExitStatus(wizerr.LocalFSRefused) {
		t.Fatal(st)
	}
	_ = os.WriteFile(v, []byte(`{"a":1,"a":2}`), 0o600)
	if st, _, _ := do(t, "", "query", "-f", q, "--vars", v); st != 2 {
		t.Fatal(st)
	}
	if st, _, _ := do(t, "", "query", "-f", q, "--vars", filepath.Join(ws, "reports", "d", "missing.json")); st != wizerr.ExitStatus(wizerr.LocalFSRefused) {
		t.Fatal(st)
	}
	if st, _, _ := do(t, "", "query", "-f", q, "--op", "Wrong", "--profile", "Bad Profile"); st != wizerr.ExitStatus(wizerr.ConfigInvalid) {
		t.Fatal(st)
	}
	// a Wiz 4xx shows the capped body on stderr
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		testutil.JSON(w, 400, map[string]any{"errors": []any{map[string]any{"message": "Field 'bogus' is not defined"}}})
	})
	if st, _, errs := do(t, "{ bogus }", "query", "-f", "-"); st != 6 || !strings.Contains(errs, "Field 'bogus' is not defined") {
		t.Fatalf("%d %q", st, errs)
	}
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		testutil.JSON(w, 200, map[string]any{"data": "not an object but valid"})
	})
	if st, out, _ := do(t, "{ a }", "query", "-f", "-"); st != 0 || !strings.Contains(out, "not an object") {
		t.Fatalf("%d %q", st, out)
	}
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	if st, _, _ := do(t, "{ a }", "query", "-f", "-"); st == 0 {
		t.Fatal("a 401 must fail")
	}
}

func TestInProcessLogin(t *testing.T) {
	clean(t)
	e := setup(t)
	var polls int32
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") == "" {
			testutil.JSON(w, 200, map[string]any{"device_code": "DC", "verification_uri_complete": "https://app.wiz.io/d", "interval": 1, "expires_in": 30})
			return
		}
		if atomic.AddInt32(&polls, 1) == 1 {
			testutil.JSON(w, 400, map[string]any{"error": "authorization_pending"})
			return
		}
		testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT("L"), "refresh_token": "RL", "client_id": "CL"})
	})
	if st, out, errs := do(t, "", "login"); st != 0 || !strings.Contains(out, "https://app.wiz.io/d") {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if st, _, _ := do(t, "", "login", "--api-url", "https://evil.com/graphql"); st != wizerr.ExitStatus(wizerr.ConfigInvalid) {
		t.Fatal(st)
	}
	if st, _, _ := do(t, "", "login", "--profile", "Bad Profile"); st != wizerr.ExitStatus(wizerr.ConfigInvalid) {
		t.Fatal(st)
	}
}

func TestInProcessBridge(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("B", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	if st, out, _ := do(t, "", "bridge", "version"); st != 0 || !strings.Contains(out, `"bridge_sha256"`) {
		t.Fatalf("%d %q", st, out)
	}
	req := `{"protocol":1,"api_url":null,"query":"{ projects { totalCount } }","variables":null,"operation_name":null}`
	if st, out, errs := do(t, req, "bridge", "gql"); st != 0 || !strings.Contains(out, `"ok":true`) || errs != "" {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if st, out, _ := do(t, `{"protocol":1}`, "bridge", "api-url"); st != 0 || !strings.Contains(out, "api.us17.app.wiz.io") {
		t.Fatalf("%d %q", st, out)
	}
	if st, out, _ := do(t, "", "bridge", "ensure-login"); st != 0 || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("%d %q", st, out)
	}
	// bridge verify, read-only, against the real wrapper directory
	wq := testutil.WizQueryDir(t)
	if st, out, errs := do(t, "", "bridge", "verify", "--dir", wq); st != 0 || strings.Count(out, "ok  ") != 4 || errs != "" {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if st, _, errs := do(t, "", "bridge", "verify"); st != 2 || !strings.Contains(errs, "USAGE") {
		t.Fatalf("%d %q", st, errs)
	}
	if st, _, _ := do(t, "", "bridge", "install", "--dest", t.TempDir()); st != 2 {
		t.Fatalf("bridge install no longer exists: %d", st)
	}
	if st, out, _ := do(t, "", "bridge", "bogus"); st != 2 || !strings.Contains(out, "USAGE") {
		t.Fatalf("%d %q", st, out)
	}
	if st, out, _ := do(t, `{"protocol":1,"query":"mutation { x }"}`, "bridge", "gql"); st != 3 || !strings.Contains(out, "READ_ONLY_REFUSED") {
		t.Fatalf("%d %q", st, out)
	}
}

// the fix end to end: what reaches stderr for a 400 body with CR and TAB after the JSON value.
func TestAWiz400BodyWithTrailingCRAndTabNeverReachesStderrRaw(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("W", "https://api.us17.app.wiz.io/graphql"))
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte("{\"a\":1}\r\r\t\t "))
	})
	st, out, errs := do(t, "{ a }", "query", "-f", "-")
	if st != 6 || out != "" || !strings.Contains(errs, "HTTP_ERROR") || !strings.Contains(errs, `"a": 1`) {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if strings.ContainsAny(errs, "\r\t") {
		t.Fatalf("raw CR or TAB on stderr: %q", errs)
	}
}

func TestFinishPrintsBodyAndMapsNonWizErrors(t *testing.T) {
	var b bytes.Buffer
	st := finish(wizerr.New(wizerr.HTTPError, "HTTP 400 from Wiz GraphQL.").WithDetail("body", "{\n  \"a\": 1\n}"), &b)
	if st != 6 || !strings.Contains(b.String(), "wiz-graph-client: HTTP_ERROR: HTTP 400") || !strings.Contains(b.String(), "\"a\": 1") {
		t.Fatalf("%d %q", st, b.String())
	}
	b.Reset()
	if st := finish(errors.New("boom \x1b[31m"), &b); st != 70 || strings.ContainsRune(b.String(), 0x1b) || strings.Contains(b.String(), "boom") {
		t.Fatalf("%d %q", st, b.String())
	}
	if finish(nil, &b) != 0 {
		t.Fatal("nil is success")
	}
}

func TestReadInputRefusesOversizedStdin(t *testing.T) {
	clean(t)
	setup(t)
	if st, _, errs := do(t, strings.Repeat("x", 300*1024), "query", "-f", "-"); st != wizerr.ExitStatus(wizerr.LimitExceeded) || !strings.Contains(errs, "LIMIT_EXCEEDED") {
		t.Fatalf("%d %q", st, errs)
	}
}
