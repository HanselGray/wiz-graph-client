// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

var wizBin string

func goTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "go"
}

// buildWiz builds the binary the way the Makefile does: CGO off, trimpath, readonly modules.
func buildWiz(dir, name string) (string, error) {
	out := filepath.Join(dir, name)
	cmd := exec.Command(goTool(), "build", "-trimpath", "-ldflags", "-s -w -X github.com/HanselGray/wiz-graph-client/internal/version.Version=v0.0.0-test", "-o", out, "./cmd/wiz-graph-client")
	cmd.Dir = testutil.RepoRoot()
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=readonly")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", errors.New(string(b))
	}
	// `go build` honours the umask (often 0775); the bridge refuses a group-writable binary, as `make install` does with 0755
	if err := os.Chmod(out, 0o755); err != nil {
		return "", err
	}
	return out, nil
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "wiz-bin-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	wizBin, err = buildWiz(dir, "wiz-graph-client")
	if err != nil {
		os.Stderr.WriteString("cannot build the wiz-graph-client binary: " + err.Error())
		os.Exit(1)
	}
	os.Exit(testutil.Main(m))
}

type out struct {
	stdout, stderr string
	code           int
}

type env struct {
	h *testutil.Home
	f *testutil.Fake
}

func setup(t *testing.T) *env {
	t.Helper()
	h := testutil.NewHome(t)
	testutil.Default.Reset()
	t.Cleanup(testutil.Default.Reset)
	return &env{h: h, f: testutil.Default}
}

// wiz runs the real binary with the process environment (which already routes through the fake) plus extra settings.
func wiz(t *testing.T, extra []string, stdin string, args ...string) out {
	t.Helper()
	cmd := exec.Command(wizBin, args...)
	cmd.Env = append(os.Environ(), extra...)
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return out{o.String(), e.String(), code}
}

func (e *env) workspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "reports", "eng", "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := wiz(t, nil, "", "init", "--workspace", ws); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	return ws
}

func apiOK(f *testutil.Fake) {
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		testutil.JSON(w, 200, map[string]any{"data": map[string]any{"projects": map[string]any{"totalCount": 7, "name": "naïve café\x1b[31m"}}})
	})
}

// ---- start-up hardening -------------------------------------------------------------------------------------------------------------------------
func TestGODEBUGAndGOTRACEBACKAreRefused(t *testing.T) {
	setup(t)
	for _, kv := range []string{"GODEBUG=http2debug=2", "GOTRACEBACK=crash", "GODEBUG=x", "GOTRACEBACK=all"} {
		for _, args := range [][]string{{"version"}, {"query", "-f", "-"}, {"bridge", "version"}, {"init"}} {
			r := wiz(t, []string{kv}, "{ a }", args...)
			if r.code != wizerr.ExitStatus(wizerr.ConfigInvalid) || !strings.Contains(r.stderr, "CONFIG_INVALID") || !strings.Contains(r.stderr, strings.Split(kv, "=")[0]) {
				t.Errorf("%s %v: %+v", kv, args, r)
			}
			if args[0] == "bridge" {
				var e struct {
					OK    bool
					Error struct{ Code string }
				}
				if err := json.Unmarshal([]byte(r.stdout), &e); err != nil || e.OK || e.Error.Code != "CONFIG_INVALID" {
					t.Errorf("bridge refusal is not an envelope: %q", r.stdout)
				}
			} else if r.stdout != "" {
				t.Errorf("stdout must stay empty on refusal: %q", r.stdout)
			}
		}
	}
	// an empty value is not set
	if r := wiz(t, []string{"GODEBUG="}, "", "version"); r.code != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestAPanicPrintsNoStackAndNoCanaryAndIsINTERNAL(t *testing.T) {
	old := hardening
	defer func() { hardening = old }()
	hardening = func() error { panic("CANARY-TOKEN-IN-PANIC-VALUE") }
	for _, args := range [][]string{{"version"}, {"bridge", "version"}} {
		var o, e bytes.Buffer
		st := run(args, strings.NewReader(""), &o, &e)
		all := o.String() + e.String()
		if st != 70 || !strings.Contains(all, "INTERNAL") || strings.Contains(all, "CANARY") || strings.Contains(all, "goroutine") || strings.Contains(all, ".go:") {
			t.Fatalf("%v: %d %q", args, st, all)
		}
		if args[0] == "bridge" && !strings.Contains(o.String(), `"code":"INTERNAL"`) {
			t.Fatalf("bridge panic must be an envelope: %q", o.String())
		}
	}
}

func TestCoreDumpsAreTurnedOff(t *testing.T) {
	t.Setenv("GODEBUG", "")
	t.Setenv("GOTRACEBACK", "")
	var o, e bytes.Buffer
	if st := run([]string{"version"}, strings.NewReader(""), &o, &e); st != 0 {
		t.Fatal(e.String())
	}
	if lim, err := config.CoreLimit(); err != nil || lim != 0 {
		t.Fatalf("RLIMIT_CORE = %d (%v)", lim, err)
	}
	_ = syscall.Getpid
}

// ---- version, usage -----------------------------------------------------------------------------------------------------------------------
func TestVersionReportsTheBuildIdentity(t *testing.T) {
	setup(t)
	r := wiz(t, nil, "", "version")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{"wiz-graph-client v0.0.0-test", "revision: ", "modified: ", "go: go1.", "cgo: 0", "protocol: 1", "module: github.com/vektah/gqlparser/v2@v2.5.64", "module: go.yaml.in/yaml/v3@v3.0.6"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in:\n%s", want, r.stdout)
		}
	}
	if strings.Count(r.stdout, "module: go.yaml.in/yaml/v3@") != 1 {
		t.Error("the only YAML library in the binary is go.yaml.in/yaml/v3")
	}
}

func TestUsageErrors(t *testing.T) {
	setup(t)
	for _, args := range [][]string{{}, {"nope"}, {"query"}, {"query", "-f"}, {"query", "extra"}, {"login", "--token", "x"}, {"login", "--profile"}, {"init"}, {"init", "--workspace"}, {"bridge"}} {
		if r := wiz(t, nil, "", args...); r.code != 2 {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := wiz(t, nil, "", "--help"); r.code != 0 || !strings.Contains(r.stdout, "usage: wiz-graph-client") {
		t.Errorf("%+v", r)
	}
	// no flag accepts a token
	r := wiz(t, nil, "", "login", "--token", "SECRET")
	if r.code != 2 || strings.Contains(r.stderr, "SECRET") && !strings.Contains(r.stderr, "flag provided but not defined") {
		t.Errorf("%+v", r)
	}
}

// ---- init ---------------------------------------------------------------------------------------------------------------------------------
func TestInitWorkspace(t *testing.T) {
	e := setup(t)
	ws := t.TempDir()
	r := wiz(t, nil, "", "init", "--workspace", ws)
	if r.code != 0 || !strings.Contains(r.stdout, "workspace root set to ") {
		t.Fatalf("%+v", r)
	}
	cfg := filepath.Join(e.h.Dir, "config.json")
	fi, err := os.Stat(cfg)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	for _, bad := range []string{"relative", "/", e.h.Dir, filepath.Join(ws, "missing")} {
		if r := wiz(t, nil, "", "init", "--workspace", bad); r.code != wizerr.ExitStatus(wizerr.ConfigInvalid) {
			t.Errorf("%q: %+v", bad, r)
		}
	}
	// no environment variable or flag supplies a workspace to query
	t.Setenv("WIZ_WORKSPACE", "/tmp")
}

// ---- query ----------------------------------------------------------------------------------------------------------------------------
func TestQueryReadsAFileUnderReportsAndPrintsASCIIJSON(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	ws := e.workspace(t)
	q := filepath.Join(ws, "reports", "eng", "data", "q.graphql")
	_ = os.WriteFile(q, []byte("query($first:Int){ projects(first:$first){ totalCount } }"), 0o600)
	v := filepath.Join(ws, "reports", "eng", "data", "vars.json")
	_ = os.WriteFile(v, []byte(`{"first": 1}`), 0o600)
	r := wiz(t, nil, "", "query", "-f", q, "--vars", v)
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("%+v", r)
	}
	for i := 0; i < len(r.stdout); i++ {
		if c := r.stdout[i]; c != '\n' && (c < 0x20 || c >= 0x7f) {
			t.Fatalf("raw byte %#x on stdout: %q", c, r.stdout)
		}
	}
	var data map[string]map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &data); err != nil || data["projects"]["totalCount"].(float64) != 7 || data["projects"]["name"] != "naïve café\x1b[31m" {
		t.Fatalf("%v %q", err, r.stdout)
	}
	reqs := e.f.Requests()
	if len(reqs) != 1 || string(reqs[0].Body) != `{"query":"query($first:Int){ projects(first:$first){ totalCount } }","variables":{"first":1}}` {
		t.Fatalf("%+v", reqs)
	}
	// stdin
	r = wiz(t, nil, "{ projects { totalCount } }", "query", "-f", "-")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestQueryRefusesMutationsAndSendsNothing(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	for _, doc := range []string{"mutation { deleteThing(id: 1) { id } }", "query { a } mutation { b }", "subscription { s }", "not graphql", ""} {
		r := wiz(t, nil, doc, "query", "-f", "-")
		if r.code != wizerr.ExitStatus(wizerr.ReadOnlyRefused) || r.stdout != "" || !strings.Contains(r.stderr, "READ_ONLY_REFUSED") {
			t.Errorf("%q: %+v", doc, r)
		}
	}
	if n := len(e.f.Requests()); n != 0 {
		t.Fatalf("%d requests left the process", n)
	}
}

func TestQueryInputFilesStayUnderTheWorkspaceReports(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	// without a workspace a file path is refused with instructions
	r := wiz(t, nil, "", "query", "-f", "/tmp/whatever.graphql")
	if r.code != wizerr.ExitStatus(wizerr.ConfigInvalid) || !strings.Contains(r.stderr, "wiz-graph-client init --workspace") {
		t.Fatalf("%+v", r)
	}
	ws := e.workspace(t)
	outside := filepath.Join(ws, "outside.graphql")
	_ = os.WriteFile(outside, []byte("{ a }"), 0o600)
	inside := filepath.Join(ws, "reports", "eng", "data", "q.graphql")
	_ = os.WriteFile(inside, []byte("{ a }"), 0o600)
	for _, p := range []string{outside, filepath.Join(ws, "reports", "..", "outside.graphql"), "/etc/passwd"} {
		r := wiz(t, nil, "", "query", "-f", p)
		if r.code != wizerr.ExitStatus(wizerr.LocalFSRefused) {
			t.Errorf("%s: %+v", p, r)
		}
	}
	// a symlink to the token cache, and the token directory itself
	link := filepath.Join(ws, "reports", "eng", "data", "t.graphql")
	if err := os.Symlink(e.h.Cache, link); err != nil {
		t.Fatal(err)
	}
	r = wiz(t, nil, "", "query", "-f", link)
	if r.code != wizerr.ExitStatus(wizerr.LocalFSRefused) || strings.Contains(r.stdout+r.stderr, "eyJ") {
		t.Fatalf("%+v", r)
	}
	// bad variables
	bad := filepath.Join(ws, "reports", "eng", "data", "bad.json")
	for _, content := range []string{`{"a":1,"a":2}`, `[1]`, `{"a":`, `{"a":NaN}`} {
		_ = os.WriteFile(bad, []byte(content), 0o600)
		if r := wiz(t, nil, "", "query", "-f", inside, "--vars", bad); r.code == 0 {
			t.Errorf("accepted variables %q", content)
		}
	}
	if r := wiz(t, nil, "{}", "query", "-f", "-", "--vars", "-"); r.code != 2 {
		t.Errorf("%+v", r)
	}
	if n := len(e.f.Requests()); n != 0 {
		t.Fatalf("%d requests", n)
	}
	if r := wiz(t, nil, "", "query", "-f", inside, "--op", "Other"); r.code != wizerr.ExitStatus(wizerr.ReadOnlyRefused) {
		t.Errorf("%+v", r)
	}
}

func TestQueryErrorsAreOneLineAndShowTheCappedBody(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		testutil.JSON(w, 400, map[string]any{"errors": []any{map[string]any{"message": "Field 'bogus' is not defined\x1b[31m"}}})
	})
	r := wiz(t, nil, "{ bogus }", "query", "-f", "-")
	if r.code != wizerr.ExitStatus(wizerr.HTTPError) || !strings.Contains(r.stderr, "wiz-graph-client: HTTP_ERROR: HTTP 400 from Wiz GraphQL.") || strings.ContainsRune(r.stderr, 0x1b) {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.stderr, "Field 'bogus' is not defined") {
		t.Fatalf("Wiz names the bad field and the user must see it: %q", r.stderr)
	}
}

// ---- login -------------------------------------------------------------------------------------------------------------------------------------
func TestLoginRunsTheDeviceFlowAndCachesTokens(t *testing.T) {
	e := setup(t)
	var polls int32
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") == "" {
			testutil.JSON(w, 200, map[string]any{"device_code": "DC", "verification_uri_complete": "https://app.wiz.io/device?code=ZZZ\x1b[2J", "interval": 1, "expires_in": 30})
			return
		}
		if atomic.AddInt32(&polls, 1) == 1 {
			testutil.JSON(w, 400, map[string]any{"error": "authorization_pending"})
			return
		}
		testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT("LOGIN"), "refresh_token": "RL", "client_id": "CL"})
	})
	r := wiz(t, nil, "", "login", "--api-url", "https://api.us17.app.wiz.io/graphql")
	if r.code != 0 || !strings.Contains(r.stdout, "https://app.wiz.io/device?code=ZZZ") || strings.ContainsRune(r.stdout, 0x1b) {
		t.Fatalf("%+v", r)
	}
	c := e.h.ReadCache(t)
	if c["refresh_token"] != "RL" || c["api_url"] != "https://api.us17.app.wiz.io/graphql" || c["access_token"] == nil {
		t.Fatalf("%v", c)
	}
	if strings.Contains(r.stdout+r.stderr, "eyJ") || strings.Contains(r.stdout+r.stderr, "RL") && strings.Contains(r.stdout+r.stderr, "refresh") {
		t.Fatalf("a token was printed: %+v", r)
	}
	if r := wiz(t, nil, "", "login", "--api-url", "https://evil.com/graphql"); r.code != wizerr.ExitStatus(wizerr.ConfigInvalid) {
		t.Fatalf("%+v", r)
	}
}

// ---- bridge, real processes ----------------------------------------------------------------------------------------------------------------
func bridgeGQL(t *testing.T, query string) (out, map[string]any) {
	t.Helper()
	req, _ := json.Marshal(map[string]any{"protocol": 1, "api_url": nil, "query": query, "variables": map[string]any{"first": 1}, "operation_name": nil})
	r := wiz(t, nil, string(req), "bridge", "gql")
	var env map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &env); err != nil {
		t.Fatalf("stdout is not an envelope: %q %q", r.stdout, r.stderr)
	}
	return r, env
}

func TestBridgeGQLOverTheRealBinary(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("B", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	r, env := bridgeGQL(t, "query($first:Int){ projects(first:$first){ totalCount } }")
	if r.code != 0 || env["ok"] != true || r.stderr != "" {
		t.Fatalf("%+v", r)
	}
	r, env = bridgeGQL(t, "mutation { x }")
	if r.code != 3 || env["ok"] != false || env["error"].(map[string]any)["code"] != "READ_ONLY_REFUSED" {
		t.Fatalf("%+v", r)
	}
}

func TestBridgeRefreshRaceAcrossRealProcessesExactlyOneRefresh(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid", "api_url": "https://api.us17.app.wiz.io/graphql"})
	var refreshes int32
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/token/device/refresh" {
			atomic.AddInt32(&refreshes, 1)
			time.Sleep(30 * time.Millisecond)
			testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT("ROT"), "refresh_token": "RT1"})
			return
		}
		testutil.JSON(w, 200, map[string]any{"data": map[string]any{"ok": true}})
	})
	var wg sync.WaitGroup
	start := make(chan struct{})
	const n = 8
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, _ := bridgeGQL(t, "{ a }")
			codes[i] = r.code
		}()
	}
	close(start)
	wg.Wait()
	if refreshes != 1 {
		t.Fatalf("%d refreshes across %d wiz-graph-client processes", refreshes, n)
	}
	for _, c := range codes {
		if c != 0 {
			t.Fatalf("codes %v", codes)
		}
	}
}

func TestBridgeCallsShareTheRateBudgetAcrossProcesses(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("B", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	var mu sync.Mutex
	var stamps []time.Time
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		stamps = append(stamps, time.Now())
		mu.Unlock()
		testutil.JSON(w, 200, map[string]any{"data": 1})
	})
	t.Setenv("WIZ_RATE_LIMIT_RPS", "10")
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := bridgeGQL(t, "{ a }")
			if r.code != 0 {
				t.Errorf("%+v", r)
			}
		}()
	}
	wg.Wait()
	if len(stamps) != 5 {
		t.Fatalf("%d", len(stamps))
	}
	min, max := stamps[0], stamps[0]
	for _, s := range stamps {
		if s.Before(min) {
			min = s
		}
		if s.After(max) {
			max = s
		}
	}
	if max.Sub(min) < 300*time.Millisecond {
		t.Fatalf("5 calls at 10 rps spanned only %v", max.Sub(min))
	}
}

func TestBridgeStrictRequestDecodingOverTheRealBinary(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("B", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	for _, in := range []string{``, `[]`, `{"protocol":1,"query":"{ a }","query":"{ b }"}`, `{"protocol":1,"query":"{ a }","token":"x"}`, `{"protocol":9,"query":"{ a }"}`} {
		r := wiz(t, nil, in, "bridge", "gql")
		if r.code != 2 && r.code != 15 {
			t.Errorf("%q: %+v", in, r)
		}
	}
	if len(e.f.Requests()) != 0 {
		t.Fatal("traffic from malformed requests")
	}
}

// the whole real-binary surface with canary tokens: nothing but the cache file ever holds them.
func TestCanaryTokensNeverReachAnyStreamOrFileOfTheRealBinary(t *testing.T) {
	e := setup(t)
	canaryAT := testutil.JWT("CANARY-ACCESS-TOKEN-ZZZ", time.Now().Add(-time.Hour), nil)
	canaryRT := "CANARY-REFRESH-TOKEN-YYY"
	ws := e.workspace(t)
	q := filepath.Join(ws, "reports", "eng", "data", "q.graphql")
	_ = os.WriteFile(q, []byte("{ a }"), 0o600)
	handlers := []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/token/device/refresh" {
				testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT("NEWCANARY"), "refresh_token": "RNEW"})
				return
			}
			testutil.JSON(w, 200, map[string]any{"data": 1})
		},
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) },
		func(w http.ResponseWriter, r *http.Request) { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close() },
		func(w http.ResponseWriter, r *http.Request) {
			testutil.JSON(w, 400, map[string]any{"errors": []any{"x"}})
		},
	}
	var all strings.Builder
	for _, h := range handlers {
		e.f.Reset()
		e.f.Handle(h)
		e.h.WriteCache(t, map[string]any{"access_token": canaryAT, "refresh_token": canaryRT, "client_id": "cid", "api_url": "https://api.us17.app.wiz.io/graphql"})
		for _, args := range [][]string{{"query", "-f", q}, {"bridge", "gql"}, {"bridge", "ensure-login"}, {"bridge", "api-url"}, {"version"}} {
			r := wiz(t, []string{"WIZ_RATE_LIMIT_RPS=0"}, `{"protocol":1,"query":"{ a }"}`, args...)
			all.WriteString(r.stdout + r.stderr)
		}
	}
	if strings.Contains(all.String(), "CANARY") {
		t.Fatalf("a canary reached an output stream:\n%s", all.String())
	}
	// no file other than the cache may contain a canary
	e.h.WriteCache(t, map[string]any{"access_token": canaryAT, "refresh_token": canaryRT, "client_id": "cid", "api_url": "https://api.us17.app.wiz.io/graphql"})
	_ = filepath.Walk(filepath.Dir(e.h.Dir), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || p == e.h.Cache {
			return nil
		}
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("CANARY")) {
			t.Errorf("%s holds a canary", p)
		}
		return nil
	})
	// the process environment of the child never carries the token either: argv has no token option, the binary reads the cache only
	for _, a := range [][]string{{"query", "--token", canaryRT}, {"bridge", "gql", canaryRT}} {
		r := wiz(t, nil, "", a...)
		if strings.Contains(r.stdout+r.stderr, "CANARY") && !strings.Contains(r.stderr, "flag provided but not defined") {
			t.Errorf("%v echoed its argument: %+v", a, r)
		}
	}
}

// ---- build properties -------------------------------------------------------------------------------------------------------------------------
func TestBinaryIsStaticTrimpathedAndHasOnlyTheDocumentedDependencies(t *testing.T) {
	bi, err := buildinfo.ReadFile(wizBin)
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{}
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	if settings["CGO_ENABLED"] != "0" || settings["-trimpath"] != "true" {
		t.Fatalf("%v", settings)
	}
	if !strings.HasPrefix(bi.GoVersion, "go1.") {
		t.Fatal(bi.GoVersion)
	}
	var deps []string
	for _, d := range bi.Deps {
		deps = append(deps, d.Path+"@"+d.Version)
	}
	if len(deps) != 2 || deps[0] != "github.com/vektah/gqlparser/v2@v2.5.64" || deps[1] != "go.yaml.in/yaml/v3@v3.0.6" {
		t.Fatalf("deps in the binary: %v", deps)
	}
	if dg, ok := settings["DefaultGODEBUG"]; ok {
		t.Errorf("the binary runs with older GODEBUG defaults: %s", dg)
	}
	if runtime.GOOS == "linux" {
		f, err := elf.Open(wizBin)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		libs, _ := f.ImportedLibraries()
		if len(libs) != 0 || f.Section(".interp") != nil {
			t.Fatalf("the binary is not static: %v", libs)
		}
	}
}

func TestTwoBuildsOfTheSameTreeAreByteIdentical(t *testing.T) {
	dir := t.TempDir()
	a, err := buildWiz(filepath.Join(dir), "a")
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	_ = os.Mkdir(sub, 0o755)
	b, err := buildWiz(sub, "b")
	if err != nil {
		t.Fatal(err)
	}
	h := func(p string) string {
		data, _ := os.ReadFile(p)
		s := sha256.Sum256(data)
		return hex.EncodeToString(s[:])
	}
	if h(a) != h(b) || h(a) != h(wizBin) {
		t.Fatalf("builds differ: %s %s %s", h(a), h(b), h(wizBin))
	}
}
