// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

func TestMain(m *testing.M) {
	if os.Getenv("WIZ_AUTH_TEST_CHILD") != "" {
		os.Exit(childMain())
	}
	os.Exit(testutil.Main(m))
}

const good = "https://api.us17.app.wiz.io/graphql"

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

func (e *env) auth(t *testing.T) *Auth {
	t.Helper()
	a, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// refreshServer answers the refresh endpoint with a rotated token and counts the calls.
func (e *env) refreshServer(counter *int32, mark string) {
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/token/device/refresh" {
			n := atomic.AddInt32(counter, 1)
			time.Sleep(5 * time.Millisecond)
			testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT(mark + strconv.Itoa(int(n))), "refresh_token": "RT" + strconv.Itoa(int(n))})
			return
		}
		testutil.JSON(w, 404, map[string]any{})
	})
}

func wantCode(t *testing.T, err error, code wizerr.Code, kind string) *wizerr.Error {
	t.Helper()
	e := wizerr.Of(err)
	if e == nil || e.Code != code || (kind != "" && e.Kind() != kind) {
		t.Fatalf("want %s/%s, got %v", code, kind, err)
	}
	return e
}

// ---- cache format ------------------------------------------------------------------------------------
func TestReadsTheFlatCacheFormat(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, map[string]any{"access_token": "A", "refresh_token": "R", "client_id": "C", "api_url": good, "extra": 1})
	m, err := e.auth(t).LoadCache()
	if err != nil || m["access_token"] != "A" || m["api_url"] != good || m["extra"].(float64) != 1 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestMissingCorruptOrNonObjectCacheReadsAsEmpty(t *testing.T) {
	e := setup(t)
	a := e.auth(t)
	if m, err := a.LoadCache(); err != nil || len(m) != 0 {
		t.Fatalf("missing: %v %v", m, err)
	}
	for _, c := range []string{"", "not json", "[]", "null", "5", `"x"`, "{"} {
		if err := os.WriteFile(e.h.Cache, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		if m, err := a.LoadCache(); err != nil || m == nil || len(m) != 0 {
			t.Fatalf("%q: %v %v", c, m, err)
		}
	}
}

func TestSaveWritesFlatIndent2JSONWithOtherKeysPreserved(t *testing.T) {
	e := setup(t)
	a := e.auth(t)
	if err := a.SaveCache(map[string]any{"access_token": "A", "future_key": map[string]any{"x": 1}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(e.h.Cache)
	if !strings.HasPrefix(string(raw), "{\n  \"access_token\": \"A\",") || !json.Valid(raw) {
		t.Fatalf("%s", raw)
	}
	m, _ := a.LoadCache()
	if m["future_key"] == nil {
		t.Fatal("unknown key dropped")
	}
	fi, _ := os.Stat(e.h.Cache)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("%o", fi.Mode().Perm())
	}
}

func TestNamedProfileUsesItsOwnFileAndTheDefaultIsUntouched(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, map[string]any{"access_token": "DEFAULT"})
	a, err := New("work")
	if err != nil || a.Profile() != "work" || a.CacheFile() != filepath.Join(e.h.Dir, "tokens-work.json") {
		t.Fatalf("%v %v", a, err)
	}
	if err := a.SaveCache(map[string]any{"access_token": "WORK"}); err != nil {
		t.Fatal(err)
	}
	if e.h.ReadCache(t)["access_token"] != "DEFAULT" {
		t.Fatal("default profile cache changed")
	}
	if _, err := New("../evil"); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("%v", err)
	}
	t.Setenv("WIZ_PROFILE", "Bad Profile")
	if _, err := New(""); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("%v", err)
	}
}

func TestAnUnsafeCacheIsAnErrorNotSilentlyIgnored(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("A", good))
	_ = os.Chmod(e.h.Cache, 0o644)
	_, err := e.auth(t).AccessToken(context.Background())
	wantCode(t, err, wizerr.LocalFSRefused, "")
}

// ---- token lifecycle ----------------------------------------------------------------------------------------------------------
func TestFreshTokenIsReturnedWithoutNetwork(t *testing.T) {
	e := setup(t)
	cache := testutil.GoodCache("FRESH", good)
	e.h.WriteCache(t, cache)
	tok, err := e.auth(t).AccessToken(context.Background())
	if err != nil || tok != cache["access_token"] || len(e.f.Requests()) != 0 {
		t.Fatalf("%v %d", err, len(e.f.Requests()))
	}
}

func TestNotAuthenticated(t *testing.T) {
	e := setup(t)
	_, err := e.auth(t).AccessToken(context.Background())
	wantCode(t, err, wizerr.AuthRequired, "not_authenticated")
	e.h.WriteCache(t, map[string]any{"access_token": 5, "refresh_token": "R"})
	_, err = e.auth(t).AccessToken(context.Background())
	wantCode(t, err, wizerr.AuthRequired, "not_authenticated")
}

func TestExpiredTokenRefreshesAndRotatesBothTokens(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "NEW")
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid", "api_url": good, "keep": "me"})
	tok, err := e.auth(t).AccessToken(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("%v %d", err, n)
	}
	c := e.h.ReadCache(t)
	if c["access_token"] != tok || c["refresh_token"] != "RT1" || c["client_id"] != "cid" || c["keep"] != "me" || c["api_url"] != good {
		t.Fatalf("%v", c)
	}
	reqs := e.f.Requests()
	if len(reqs) != 1 || reqs[0].Host != "auth.app.wiz.io" || string(reqs[0].Body) != "client_id=cid&refresh_token=RT0" {
		t.Fatalf("%+v", reqs)
	}
}

func TestExpiryEdgeRefreshWhenLessThan60SecondsLeft(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "NEW")
	a := e.auth(t)
	base := time.Now()
	a.clock = func() time.Time { return base }
	for _, tc := range []struct {
		left    time.Duration
		refresh bool
	}{{61 * time.Second, false}, {59 * time.Second, true}, {-time.Second, true}, {2 * time.Hour, false}} {
		atomic.StoreInt32(&n, 0)
		e.h.WriteCache(t, map[string]any{"access_token": testutil.JWT("T", base.Add(tc.left), nil), "refresh_token": "RT0", "client_id": "cid"})
		if _, err := a.AccessToken(context.Background()); err != nil {
			t.Fatal(err)
		}
		if (n == 1) != tc.refresh {
			t.Errorf("left %v: refreshes %d", tc.left, n)
		}
	}
}

func TestNonNumericOrMissingExpForcesARefresh(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "NEW")
	for _, claims := range []string{`{"mark":1}`, `{"exp":"later"}`, `{"exp":true}`, `{"exp":null}`, `{"exp":[1]}`, `[]`, `"x"`} {
		atomic.StoreInt32(&n, 0)
		tok := "eyJhbGciOiJub25lIn0." + b64(claims) + ".sig"
		e.h.WriteCache(t, map[string]any{"access_token": tok, "refresh_token": "RT0", "client_id": "cid"})
		if _, err := e.auth(t).AccessToken(context.Background()); err != nil || n != 1 {
			t.Errorf("%s: %v %d", claims, err, n)
		}
	}
	for _, tok := range []string{"nodots", "a.b", "a.!!!.c", "a..c"} {
		atomic.StoreInt32(&n, 0)
		e.h.WriteCache(t, map[string]any{"access_token": tok, "refresh_token": "RT0", "client_id": "cid"})
		if _, err := e.auth(t).AccessToken(context.Background()); err != nil || n != 1 {
			t.Errorf("%s: %v %d", tok, err, n)
		}
	}
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestRefreshFailuresAreTyped(t *testing.T) {
	e := setup(t)
	expired := map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"}
	run := func(h http.HandlerFunc, cache map[string]any) error {
		e.f.Reset()
		e.f.Handle(h)
		e.h.WriteCache(t, cache)
		_, err := e.auth(t).AccessToken(context.Background())
		return err
	}
	// Wiz's own text/plain Unauthorized for a dead refresh token (the wiz-session-id exception): refresh_failed
	err := run(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "wiz-session-id=1")
		w.WriteHeader(401)
		_, _ = w.Write([]byte("Unauthorized"))
	}, expired)
	wantCode(t, err, wizerr.AuthRequired, "refresh_failed")
	// a web gateway
	err = run(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Via", "1.1 proxy")
		w.WriteHeader(403)
		_, _ = w.Write([]byte("<html/>"))
	}, expired)
	e1 := wantCode(t, err, wizerr.GatewayBlock, "")
	if e1.Detail["where"] != "refresh" || !strings.Contains(e1.Message, "auth.app.wiz.io") || !strings.Contains(e1.Message, "proxy") {
		t.Fatalf("%+v", e1)
	}
	if len(e.f.Requests()) != 1 {
		t.Fatalf("the gateway block was retried: %d requests", len(e.f.Requests()))
	}
	// no refresh token
	wantCode(t, run(nil, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "client_id": "c"}), wizerr.AuthRequired, "no_refresh_token")
	wantCode(t, run(nil, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "R"}), wizerr.AuthRequired, "no_refresh_token")
	// bad bodies
	for body, want := range map[string]string{`not json`: "invalid JSON", `[]`: "unexpected response shape", `{"a":1} {"b":2}`: "invalid JSON"} {
		err = run(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }, expired)
		if ee := wantCode(t, err, wizerr.HTTPError, ""); !strings.Contains(ee.Message, want) {
			t.Errorf("%q: %v", body, ee)
		}
	}
	wantCode(t, run(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"x": 1}) }, expired), wizerr.AuthRequired, "refresh_failed")
	// a 5xx from the IdP
	wantCode(t, run(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }, expired), wizerr.AuthRequired, "refresh_failed")
	// network failure is typed and class-only
	err = run(func(w http.ResponseWriter, r *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	}, expired)
	ee := wantCode(t, err, wizerr.HTTPError, "network")
	if !strings.Contains(ee.Message, "ConnectionError") && !strings.Contains(ee.Message, "RequestError") {
		t.Fatalf("%v", ee)
	}
}

// nothing malformed is ever sent, stored or echoed.
func TestMalformedTokensAreNeverSentStoredOrEchoed(t *testing.T) {
	e := setup(t)
	canary := "CANARY-REFRESH-TOKEN"
	for _, bad := range []string{canary + "\n", " " + canary, canary + "\r\nX: y", canary + ";", "é" + canary} {
		e.f.Reset()
		e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": bad, "client_id": "cid"})
		_, err := e.auth(t).AccessToken(context.Background())
		wantCode(t, err, wizerr.AuthRequired, "bad_token")
		if strings.Contains(err.Error(), "CANARY") || len(e.f.Requests()) != 0 {
			t.Fatalf("%q echoed or sent", bad)
		}
		e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "R", "client_id": bad})
		_, err = e.auth(t).AccessToken(context.Background())
		wantCode(t, err, wizerr.AuthRequired, "bad_token")
		if len(e.f.Requests()) != 0 {
			t.Fatalf("a malformed client_id was sent")
		}
	}
	// a cached fresh access token with trailing junk or a leading space is refused when used
	for _, bad := range []string{testutil.FreshJWT("T") + "\n", " " + testutil.FreshJWT("T"), testutil.FreshJWT("T") + "\r"} {
		e.h.WriteCache(t, map[string]any{"access_token": bad, "refresh_token": "R", "client_id": "c"})
		_, err := e.auth(t).AccessToken(context.Background())
		wantCode(t, err, wizerr.AuthRequired, "bad_token")
		if strings.Contains(err.Error(), "eyJ") {
			t.Fatal("echoed")
		}
	}
	// malformed material in a refresh response is not stored
	for _, resp := range []map[string]any{
		{"access_token": testutil.FreshJWT("N") + "\n", "refresh_token": "RT1"},
		{"access_token": testutil.FreshJWT("N"), "refresh_token": "R 1\n"},
		{"access_token": "not a jwt", "refresh_token": "RT1"},
	} {
		e.f.Reset()
		e.f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, resp) })
		before := map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"}
		e.h.WriteCache(t, before)
		_, err := e.auth(t).AccessToken(context.Background())
		wantCode(t, err, wizerr.AuthRequired, "bad_token")
		if got := e.h.ReadCache(t); got["access_token"] != before["access_token"] || got["refresh_token"] != "RT0" {
			t.Fatalf("malformed tokens were stored: %v", got)
		}
	}
}

// ---- refresh race ----------------------------------------------------------------------------------------------------------
func TestEightGoroutinesOneExpiredTokenExactlyOneRefresh(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "ROT")
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"})
	var wg sync.WaitGroup
	toks := make([]string, 8)
	for i := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, _ := New("") // separate Auth objects share only the cache file and the lock
			tok, err := a.AccessToken(context.Background())
			if err != nil {
				t.Error(err)
			}
			toks[i] = tok
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Fatalf("%d refreshes", n)
	}
	for _, tok := range toks {
		if tok != toks[0] || tok == "" {
			t.Fatalf("waiters got different tokens: %v", toks)
		}
	}
}

func TestControlWithoutTheLockTheSameScenarioBreaks(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "ROT")
	cache := map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"}
	e.h.WriteCache(t, cache)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, _ := New("")
			c, _ := a.LoadCache()
			_, _ = a.refresh(context.Background(), c) // the pre-fix behaviour: no lock, no re-read
		}()
	}
	wg.Wait()
	if n < 2 {
		t.Fatalf("the harness did not provoke the race (%d refreshes): the exactly-one assertion above proves nothing", n)
	}
}

func TestAWaiterRereadsTheCacheAfterTakingTheLock(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "ROT")
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"})
	a := e.auth(t)
	// hold the lock, as another process would, and put a fresh token in the cache before releasing it
	var tok string
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- a.locked(context.Background(), func() error {
			close(ready)
			time.Sleep(150 * time.Millisecond)
			return a.SaveCache(map[string]any{"access_token": testutil.FreshJWT("BY-OTHER"), "refresh_token": "RT9", "client_id": "cid"})
		})
	}()
	<-ready
	tok, err := a.AccessToken(context.Background())
	if err != nil || <-done != nil {
		t.Fatal(err)
	}
	if n != 0 || jwtClaims(tok)["mark"] != "BY-OTHER" {
		t.Fatalf("the waiter refreshed again (%d) or used a stale token", n)
	}
}

func TestTokenVanishingBetweenTheUnlockedReadAndTheLockIsNotAuthenticated(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "c"})
	a := e.auth(t)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- a.locked(context.Background(), func() error {
			close(ready)
			time.Sleep(100 * time.Millisecond)
			return a.SaveCache(map[string]any{})
		})
	}()
	<-ready
	_, err := a.AccessToken(context.Background())
	wantCode(t, err, wizerr.AuthRequired, "not_authenticated")
	<-done
}

func TestForceRefreshUsesATokenSomeoneElseJustObtained(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "ROT")
	fresh := testutil.FreshJWT("OTHER")
	e.h.WriteCache(t, map[string]any{"access_token": fresh, "refresh_token": "RT0", "client_id": "cid"})
	tok, err := e.auth(t).ForceRefresh(context.Background(), "the-stale-one")
	if err != nil || tok != fresh || n != 0 {
		t.Fatalf("%v %d", err, n)
	}
}

func TestForceRefreshRefreshesWhenTheCacheStillHoldsTheStaleToken(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "ROT")
	stale := testutil.FreshJWT("STALE") // fresh by the clock but rejected by Wiz
	e.h.WriteCache(t, map[string]any{"access_token": stale, "refresh_token": "RT0", "client_id": "cid"})
	tok, err := e.auth(t).ForceRefresh(context.Background(), stale)
	if err != nil || tok == stale || n != 1 {
		t.Fatalf("%v %d", err, n)
	}
	// a cached token that is itself expired is not reused
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD2"), "refresh_token": "RT0", "client_id": "cid"})
	if _, err := e.auth(t).ForceRefresh(context.Background(), "x"); err != nil || n != 2 {
		t.Fatalf("%v %d", err, n)
	}
}

// Processes: exactly one refresh across N child processes, with a control that provokes the race.
func childMain() int {
	mode := os.Getenv("WIZ_AUTH_TEST_CHILD")
	ctx := context.Background()
	a, err := New("")
	if err != nil {
		os.Stderr.WriteString(err.Error())
		return 3
	}
	switch mode {
	case "token":
		tok, err := a.AccessToken(ctx)
		if err != nil {
			os.Stderr.WriteString(err.Error())
			return 3
		}
		os.Stdout.WriteString(tok)
	case "nolock":
		c, _ := a.LoadCache()
		if _, err := a.refresh(ctx, c); err != nil {
			os.Stderr.WriteString(err.Error())
			return 3
		}
	}
	return 0
}

func runChildren(t *testing.T, mode string, n int, e *env) []string {
	t.Helper()
	var wg sync.WaitGroup
	out := make([]string, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(), "WIZ_AUTH_TEST_CHILD="+mode, "WIZ_TOKEN_CACHE="+e.h.Cache, "WIZ_RATE_LIMIT_RPS=0")
			<-start
			b, err := cmd.Output()
			if err != nil {
				t.Errorf("child: %v", err)
			}
			out[i] = string(b)
		}()
	}
	close(start)
	wg.Wait()
	return out
}

func TestSixProcessesOneExpiredTokenExactlyOneRefresh(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "PROC")
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"})
	toks := runChildren(t, "token", 6, e)
	if n != 1 {
		t.Fatalf("%d refreshes across processes", n)
	}
	for _, tok := range toks {
		if tok == "" || tok != toks[0] {
			t.Fatalf("processes got different tokens: %v", toks)
		}
	}
}

func TestControlWithoutTheFlockProcessesBurnTheRotatingToken(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "PROC")
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("OLD"), "refresh_token": "RT0", "client_id": "cid"})
	runChildren(t, "nolock", 6, e)
	if n < 2 {
		t.Fatalf("the harness did not provoke the cross-process race (%d refreshes)", n)
	}
}

// ---- api_url resolution -------------------------------------------------------------------------------------------
func TestPrecedenceExplicitThenEnvThenCacheThenJWT(t *testing.T) {
	e := setup(t)
	jwtTok := testutil.JWT("T", time.Now().Add(time.Hour), map[string]any{"dc": "eu9"})
	e.h.WriteCache(t, map[string]any{"access_token": jwtTok, "api_url": "https://api.cached.app.wiz.io/graphql"})
	a := e.auth(t)
	if u, err := a.ResolveAPIURL("https://api.cli.app.wiz.io/graphql"); err != nil || u != "https://api.cli.app.wiz.io/graphql" {
		t.Fatalf("%q %v", u, err)
	}
	t.Setenv("WIZ_API_URL", "https://api.env.app.wiz.io/graphql")
	if u, _ := a.ResolveAPIURL(""); u != "https://api.env.app.wiz.io/graphql" {
		t.Fatalf("env: %q", u)
	}
	if u, _ := a.ResolveAPIURL("https://api.cli.app.wiz.io/graphql"); u != "https://api.cli.app.wiz.io/graphql" {
		t.Fatalf("cli beats env: %q", u)
	}
	t.Setenv("WIZ_API_URL", "")
	if u, _ := a.ResolveAPIURL(""); u != "https://api.cached.app.wiz.io/graphql" {
		t.Fatalf("cache: %q", u)
	}
	e.h.WriteCache(t, map[string]any{"access_token": jwtTok})
	if u, err := a.ResolveAPIURL(""); err != nil || u != "https://api.eu9.app.wiz.io/graphql" {
		t.Fatalf("jwt dc claim: %q %v", u, err)
	}
}

func TestNoSourceIsANoAPIURLError(t *testing.T) {
	e := setup(t)
	_, err := e.auth(t).ResolveAPIURL("")
	ee := wantCode(t, err, wizerr.ConfigInvalid, "no_api_url")
	if !strings.Contains(ee.Message, "https://api.us17.app.wiz.io/graphql") {
		t.Fatal(ee.Message)
	}
	e.h.WriteCache(t, map[string]any{"access_token": "nothing.here.sig"})
	wantCode(t, mustErr(e.auth(t).ResolveAPIURL("")), wizerr.ConfigInvalid, "no_api_url")
}

func mustErr(_ string, err error) error { return err }

func TestBadSourcesAreHardErrorsNeverFallbacks(t *testing.T) {
	e := setup(t)
	jwtTok := testutil.JWT("T", time.Now().Add(time.Hour), map[string]any{"dc": "us1"})
	// a bad cached value does not fall back to the JWT claim
	e.h.WriteCache(t, map[string]any{"access_token": jwtTok, "api_url": "https://evil.com/graphql"})
	wantCode(t, mustErr(e.auth(t).ResolveAPIURL("")), wizerr.ConfigInvalid, "")
	// a bad env value is an error even when the cache is good
	e.h.WriteCache(t, map[string]any{"access_token": jwtTok, "api_url": good})
	t.Setenv("WIZ_API_URL", "http://api.us1.app.wiz.io/graphql")
	wantCode(t, mustErr(e.auth(t).ResolveAPIURL("")), wizerr.ConfigInvalid, "")
	t.Setenv("WIZ_API_URL", "")
	// a bad explicit value errors and is never cached
	wantCode(t, mustErr(e.auth(t).ResolveAPIURL("https://evil.com/graphql")), wizerr.ConfigInvalid, "")
	if e.h.ReadCache(t)["api_url"] != good {
		t.Fatal("the cache changed")
	}
}

func TestJWTClaimsAreValidatedNotTrusted(t *testing.T) {
	mk := func(claims map[string]any) string { return testutil.JWT("T", time.Now().Add(time.Hour), claims) }
	cases := []struct {
		name    string
		claims  map[string]any
		want    string
		wantErr bool
	}{
		{"claim holding an api url", map[string]any{"aud": "https://api.us2.app.wiz.io/graphql"}, "https://api.us2.app.wiz.io/graphql", false},
		{"claim holding a bare host", map[string]any{"aud": "api.us2.app.wiz.io"}, "https://api.us2.app.wiz.io/graphql", false},
		{"dc claim", map[string]any{"dc": "us3"}, "https://api.us3.app.wiz.io/graphql", false},
		{"namespaced dc claim", map[string]any{"https://claims.wiz.io/dc": "eu2"}, "https://api.eu2.app.wiz.io/graphql", false},
		{"numeric dc", map[string]any{"dc": 17}, "https://api.17.app.wiz.io/graphql", false},
		{"evil claim is a hard error", map[string]any{"aud": "https://api.evil.com/x.app.wiz.io"}, "", true},
		{"evil claim is not skipped for a good dc", map[string]any{"aud": "https://api.us1.app.wiz.io.evil.com/graphql", "dc": "us1"}, "", true},
		{"dc with a slash", map[string]any{"dc": "us1.evil.com/"}, "", true},
		{"dc injecting a userinfo", map[string]any{"dc": "x@evil.com#"}, "", true},
		{"structured dc", map[string]any{"dc": []any{"us1"}}, "", true},
		{"unrelated claims", map[string]any{"sub": "u", "name": "api. hello"}, "", false},
	}
	for _, c := range cases {
		got, err := JWTAPIURL(mk(c.claims))
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
	if got, err := JWTAPIURL("not.a.jwt"); got != "" || err != nil {
		t.Errorf("%q %v", got, err)
	}
}

func TestJWTExp(t *testing.T) {
	if exp, ok := JWTExp(testutil.JWT("T", time.Unix(2_000_000_000, 0), nil)); !ok || exp != 2_000_000_000 {
		t.Fatalf("%v %v", exp, ok)
	}
	for _, tok := range []string{"", "a", "a.b", "a.!.c", "a." + b64(`{"exp":"x"}`) + ".c", "a." + b64(`{"exp":1e999}`) + ".c", "a." + b64(`null`) + ".c"} {
		if _, ok := JWTExp(tok); ok {
			t.Errorf("%q accepted", tok)
		}
	}
}

// ---- login (device flow) -------------------------------------------------------------------------------------------------------
type loginRig struct {
	e      *env
	a      *Auth
	out    *bytes.Buffer
	sleeps []time.Duration
	now    time.Time
	polls  int32
}

func newLoginRig(t *testing.T, device map[string]any, polls []func(w http.ResponseWriter)) *loginRig {
	e := setup(t)
	r := &loginRig{e: e, out: &bytes.Buffer{}, now: time.Unix(1_800_000_000, 0)}
	r.a = e.auth(t)
	r.a.clock = func() time.Time { return r.now }
	r.a.sleep = func(ctx context.Context, d time.Duration) error {
		r.sleeps = append(r.sleeps, d)
		r.now = r.now.Add(d)
		return nil
	}
	e.f.Handle(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/token/device" {
			testutil.JSON(w, 404, nil)
			return
		}
		if req.Header.Get("Content-Type") == "" { // the first device call has no body and no content type
			testutil.JSON(w, 200, device)
			return
		}
		i := int(atomic.AddInt32(&r.polls, 1)) - 1
		if i >= len(polls) {
			i = len(polls) - 1
		}
		polls[i](w)
	})
	return r
}

func pending(w http.ResponseWriter) {
	testutil.JSON(w, 400, map[string]any{"error": "authorization_pending"})
}
func slowDown(w http.ResponseWriter) { testutil.JSON(w, 400, map[string]any{"error": "slow_down"}) }
func success(w http.ResponseWriter) {
	testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT("LOGIN"), "refresh_token": "RL", "client_id": "CL"})
}

var dev = map[string]any{"device_code": "DC", "verification_uri_complete": "https://app.wiz.io/device?code=ABC", "interval": 5, "expires_in": 300}

func TestLoginPollFlowSlowDownPendingUnknownNonJSONAndSuccess(t *testing.T) {
	r := newLoginRig(t, dev, []func(http.ResponseWriter){
		pending, slowDown,
		func(w http.ResponseWriter) { testutil.JSON(w, 400, map[string]any{"error": "weird_error\x1b[31m"}) },
		func(w http.ResponseWriter) { w.WriteHeader(500); _, _ = w.Write([]byte("plain text failure")) },
		success,
	})
	if err := r.a.Login(context.Background(), LoginOptions{Out: r.out}); err != nil {
		t.Fatal(err)
	}
	if len(r.sleeps) != 5 || r.sleeps[0] != 5*time.Second || r.sleeps[1] != 5*time.Second || r.sleeps[2] != 7*time.Second {
		t.Fatalf("sleeps %v", r.sleeps)
	}
	out := r.out.String()
	if !strings.Contains(out, "https://app.wiz.io/device?code=ABC") || !strings.Contains(out, `weird_error\x1b[31m`) || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("%q", out)
	}
	c := r.e.h.ReadCache(t)
	if c["refresh_token"] != "RL" || c["client_id"] != "CL" || c["access_token"] == nil {
		t.Fatalf("%v", c)
	}
	if _, has := c["api_url"]; has {
		t.Fatal("login must not persist an api_url unless asked")
	}
	if strings.Contains(out, "eyJ") {
		t.Fatal("a token was printed")
	}
}

func TestLoginMergesIntoAnExistingCacheAndPersistsTheAPIURLOnlyWhenAsked(t *testing.T) {
	r := newLoginRig(t, dev, []func(http.ResponseWriter){success})
	r.e.h.WriteCache(t, map[string]any{"keep": "me", "client_id": "OLD", "refresh_token": "OLDR"})
	if err := r.a.Login(context.Background(), LoginOptions{Out: r.out, PersistAPIURL: "https://api.us5.app.wiz.io/graphql"}); err != nil {
		t.Fatal(err)
	}
	c := r.e.h.ReadCache(t)
	if c["keep"] != "me" || c["client_id"] != "CL" || c["api_url"] != "https://api.us5.app.wiz.io/graphql" {
		t.Fatalf("%v", c)
	}
	// an invalid --api-url is refused before any request
	r2 := newLoginRig(t, dev, []func(http.ResponseWriter){success})
	err := r2.a.Login(context.Background(), LoginOptions{PersistAPIURL: "https://evil.com/graphql"})
	wantCode(t, err, wizerr.ConfigInvalid, "")
	if len(r2.e.f.Requests()) != 0 {
		t.Fatal("a request was made")
	}
}

func TestLoginKeepsTheOldRefreshAndClientWhenTheNewTokensOmitThem(t *testing.T) {
	r := newLoginRig(t, dev, []func(http.ResponseWriter){func(w http.ResponseWriter) {
		testutil.JSON(w, 200, map[string]any{"access_token": testutil.FreshJWT("L2"), "refresh_token": nil})
	}})
	r.e.h.WriteCache(t, map[string]any{"client_id": "OLD", "refresh_token": "OLDR"})
	if err := r.a.Login(context.Background(), LoginOptions{Out: r.out}); err != nil {
		t.Fatal(err)
	}
	if c := r.e.h.ReadCache(t); c["client_id"] != "OLD" || c["refresh_token"] != "OLDR" {
		t.Fatalf("%v", c)
	}
}

func TestLoginTimesOut(t *testing.T) {
	r := newLoginRig(t, map[string]any{"device_code": "DC", "verification_uri": "https://app.wiz.io/x", "interval": 5, "expires_in": 12}, []func(http.ResponseWriter){pending})
	err := r.a.Login(context.Background(), LoginOptions{Out: r.out})
	wantCode(t, err, wizerr.AuthRequired, "device_timeout")
	var total time.Duration
	for _, s := range r.sleeps {
		total += s
	}
	if total != 12*time.Second || r.sleeps[len(r.sleeps)-1] != 2*time.Second {
		t.Fatalf("never sleeps past the expiry: %v", r.sleeps)
	}
	if !strings.Contains(r.out.String(), "https://app.wiz.io/x") {
		t.Fatal("verification_uri fallback")
	}
}

func TestLoginMalformedDeviceResponses(t *testing.T) {
	for name, tc := range map[string]struct {
		dev  map[string]any
		want string
	}{
		"no device_code":        {map[string]any{"interval": 5}, "no device_code"},
		"non-numeric interval":  {map[string]any{"device_code": "D", "interval": "soon"}, "non-numeric timing"},
		"overflowing interval":  {map[string]any{"device_code": "D", "interval": json.Number("1e999")}, "non-numeric timing"},
		"list expiry":           {map[string]any{"device_code": "D", "expires_in": []any{1}}, "non-numeric timing"},
		"huge expiry":           {map[string]any{"device_code": "D", "expires_in": json.Number("1e300")}, "non-numeric timing"},
		"device_code is a list": {map[string]any{"device_code": []any{"x"}}, "no device_code"},
	} {
		r := newLoginRig(t, tc.dev, []func(http.ResponseWriter){success})
		err := r.a.Login(context.Background(), LoginOptions{Out: r.out})
		e := wantCode(t, err, wizerr.HTTPError, "")
		if !strings.Contains(e.Message, tc.want) {
			t.Errorf("%s: %v", name, e)
		}
	}
}

func TestLoginGatewayBlockAndHTTPFailures(t *testing.T) {
	e := setup(t)
	a := e.auth(t)
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Via", "1.1 blockproxy")
		w.WriteHeader(403)
	})
	err := a.Login(context.Background(), LoginOptions{})
	ee := wantCode(t, err, wizerr.GatewayBlock, "")
	if ee.Detail["where"] != "login" || !strings.Contains(ee.Message, "blockproxy") {
		t.Fatalf("%+v", ee)
	}
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	ee = wantCode(t, a.Login(context.Background(), LoginOptions{}), wizerr.HTTPError, "")
	if !strings.Contains(ee.Message, "HTTP 503") {
		t.Fatal(ee)
	}
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not json")) })
	wantCode(t, a.Login(context.Background(), LoginOptions{}), wizerr.HTTPError, "")
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	})
	wantCode(t, a.Login(context.Background(), LoginOptions{}), wizerr.HTTPError, "network")
}

// The identity provider does not get to choose the polling interval.
func TestLoginIntervalIsClamped(t *testing.T) {
	for _, tc := range []struct {
		interval any
		first    time.Duration
	}{{0, 1 * time.Second}, {-5, 1 * time.Second}, {1, 1 * time.Second}, {5, 5 * time.Second}, {60, 60 * time.Second}, {99999, 60 * time.Second}} {
		d := map[string]any{"device_code": "D", "verification_uri": "https://app.wiz.io/x", "interval": tc.interval, "expires_in": 100000}
		r := newLoginRig(t, d, []func(http.ResponseWriter){success})
		if err := r.a.Login(context.Background(), LoginOptions{Out: r.out}); err != nil {
			t.Fatal(err)
		}
		if r.sleeps[0] != tc.first {
			t.Errorf("interval %v: first sleep %v, want %v", tc.interval, r.sleeps[0], tc.first)
		}
	}
}

func TestSlowDownCannotPushTheIntervalPastTheCap(t *testing.T) {
	d := map[string]any{"device_code": "D", "verification_uri": "https://app.wiz.io/x", "interval": 58, "expires_in": 100000}
	r := newLoginRig(t, d, []func(http.ResponseWriter){slowDown, slowDown, slowDown, success})
	if err := r.a.Login(context.Background(), LoginOptions{Out: r.out}); err != nil {
		t.Fatal(err)
	}
	for _, s := range r.sleeps {
		if s > 60*time.Second {
			t.Fatalf("sleep %v", s)
		}
	}
}

func TestLoginWaitIsBoundedByTheDeviceCodeExpiryAndThePollTimeout(t *testing.T) {
	d := map[string]any{"device_code": "D", "verification_uri": "https://app.wiz.io/x", "interval": 30, "expires_in": 100000}
	r := newLoginRig(t, d, []func(http.ResponseWriter){pending})
	err := r.a.Login(context.Background(), LoginOptions{Out: r.out, PollTimeout: 100})
	wantCode(t, err, wizerr.AuthRequired, "device_timeout")
	var total time.Duration
	for _, s := range r.sleeps {
		total += s
	}
	if total != 160*time.Second || !strings.Contains(r.out.String(), "up to 160s") {
		t.Fatalf("total %v: %q", total, r.out.String())
	}
}

func TestLoginMalformedTokensAreNotStored(t *testing.T) {
	for _, resp := range []map[string]any{
		{"access_token": testutil.FreshJWT("L") + "\n", "refresh_token": "R"},
		{"access_token": testutil.FreshJWT("L"), "refresh_token": "R\n"},
		{"access_token": testutil.FreshJWT("L"), "refresh_token": "R", "client_id": "C D"},
		{"access_token": testutil.FreshJWT("L"), "refresh_token": 5},
		{"access_token": testutil.FreshJWT("L"), "refresh_token": "R", "client_id": []any{"x"}},
	} {
		resp := resp
		r := newLoginRig(t, dev, []func(http.ResponseWriter){func(w http.ResponseWriter) { testutil.JSON(w, 200, resp) }})
		r.e.h.WriteCache(t, map[string]any{"keep": "me"})
		err := r.a.Login(context.Background(), LoginOptions{Out: r.out})
		wantCode(t, err, wizerr.AuthRequired, "bad_token")
		if c := r.e.h.ReadCache(t); c["access_token"] != nil || c["keep"] != "me" {
			t.Fatalf("stored: %v", c)
		}
	}
}

func TestLoginIgnoresA200WithoutAnAccessTokenAndKeepsPolling(t *testing.T) {
	r := newLoginRig(t, dev, []func(http.ResponseWriter){func(w http.ResponseWriter) { testutil.JSON(w, 200, map[string]any{"status": "wait"}) }, success})
	if err := r.a.Login(context.Background(), LoginOptions{Out: r.out}); err != nil || len(r.sleeps) != 2 {
		t.Fatalf("%v %v", err, r.sleeps)
	}
	r = newLoginRig(t, dev, []func(http.ResponseWriter){func(w http.ResponseWriter) { _, _ = w.Write([]byte("<<not json")) }})
	wantCode(t, r.a.Login(context.Background(), LoginOptions{Out: r.out}), wizerr.HTTPError, "")
}

func TestLoginStopsWhenTheContextIsDone(t *testing.T) {
	r := newLoginRig(t, dev, []func(http.ResponseWriter){pending})
	r.a.sleep = func(ctx context.Context, d time.Duration) error { return wizerr.New(wizerr.Deadline, "deadline") }
	wantCode(t, r.a.Login(context.Background(), LoginOptions{}), wizerr.Deadline, "")
}

func TestEnsureLogin(t *testing.T) {
	e := setup(t)
	var n int32
	e.refreshServer(&n, "E")
	// valid token: nothing to do, no network
	e.h.WriteCache(t, testutil.GoodCache("OK", good))
	if err := e.auth(t).EnsureLogin(context.Background(), false, nil); err != nil || len(e.f.Requests()) != 0 {
		t.Fatalf("%v", err)
	}
	// nothing cached, no terminal: the AUTH_REQUIRED error comes back and no login starts
	_ = os.Remove(e.h.Cache)
	err := e.auth(t).EnsureLogin(context.Background(), false, nil)
	wantCode(t, err, wizerr.AuthRequired, "not_authenticated")
	if len(e.f.Requests()) != 0 {
		t.Fatal("login started without a terminal")
	}
	// gateway block during refresh is returned, never turned into a login
	e.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("O"), "refresh_token": "R", "client_id": "c"})
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(403)
	})
	wantCode(t, e.auth(t).EnsureLogin(context.Background(), true, nil), wizerr.GatewayBlock, "")
	// a terminal and no cache: the device login runs
	_ = os.Remove(e.h.Cache)
	e.f.Reset()
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("Content-Type")) == 0 {
			testutil.JSON(w, 200, dev)
			return
		}
		success(w)
	})
	a := e.auth(t)
	a.sleep = func(context.Context, time.Duration) error { return nil }
	var out bytes.Buffer
	if err := a.EnsureLogin(context.Background(), true, &out); err != nil {
		t.Fatal(err)
	}
	if e.h.ReadCache(t)["refresh_token"] != "RL" {
		t.Fatal("not logged in")
	}
}

func TestSleepCtx(t *testing.T) {
	if err := sleepCtx(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wantCode(t, sleepCtx(ctx, time.Hour), wizerr.Deadline, "")
	_ = errors.New
	_ = config.GQLMaxAttempts
}

// the canary never appears in any error, output or file other than the cache.
func TestCanaryTokensNeverAppearInErrorsOrOutput(t *testing.T) {
	e := setup(t)
	canaryAT := testutil.JWT("CANARY-ACCESS-TOKEN", time.Now().Add(-time.Hour), nil)
	canaryRT := "CANARY-REFRESH-TOKEN-0123456789"
	var sink bytes.Buffer
	scan := func(label string, err error) {
		if err != nil {
			sink.WriteString(label + ": " + err.Error() + "\n")
			if e := wizerr.Of(err); e != nil {
				for _, v := range e.Detail {
					sink.WriteString(label + ": " + toS(v) + "\n")
				}
			}
		}
	}
	scenarios := []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) {
			testutil.JSON(w, 200, map[string]any{"access_token": canaryAT + "\n"})
		},
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) },
		func(w http.ResponseWriter, r *http.Request) { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close() },
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("echo " + canaryRT)) },
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Via", "1.1 proxy")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(407)
		},
	}
	for i, h := range scenarios {
		e.f.Reset()
		e.f.Handle(h)
		e.h.WriteCache(t, map[string]any{"access_token": canaryAT, "refresh_token": canaryRT, "client_id": "cid"})
		_, err := e.auth(t).AccessToken(context.Background())
		scan("refresh"+strconv.Itoa(i), err)
		_, err = e.auth(t).ForceRefresh(context.Background(), canaryAT)
		scan("force"+strconv.Itoa(i), err)
	}
	var out bytes.Buffer
	r := newLoginRig(t, dev, []func(http.ResponseWriter){success})
	_ = r.a.Login(context.Background(), LoginOptions{Out: &out})
	sink.Write(out.Bytes())
	for _, canary := range []string{"CANARY-ACCESS-TOKEN", "CANARY-REFRESH-TOKEN", canaryAT} {
		if strings.Contains(sink.String(), canary) {
			t.Fatalf("%s leaked:\n%s", canary, sink.String())
		}
	}
}

func toS(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// The sign-in link goes to a person.  A link that is not an https link to a Wiz host is a phishing page and must be refused, not printed.
func TestLoginRefusesASignInLinkToAnotherHost(t *testing.T) {
	for name, link := range map[string]string{
		"look-alike letter": "https://\u0430pp.wiz.io.attacker.example/device?user_code=ABCD-EFGH",
		"foreign host":      "https://attacker.example/device?user_code=ABCD-EFGH",
		"wiz name inside":   "https://app.wiz.io.attacker.example/device",
		"userinfo":          "https://app.wiz.io@attacker.example/device",
		"plain http":        "http://app.wiz.io/device",
		"other port":        "https://app.wiz.io:8443/device",
		"control character": "https://app.wiz.io/device?c=1\x1b[2J",
		"space":             "https://app.wiz.io/device x",
		"backslash":         "https://app.wiz.io\\@attacker.example/",
		"empty":             "",
		"not a URL":         "app.wiz.io/device",
		"javascript":        "javascript:alert(1)",
	} {
		d := map[string]any{"device_code": "DC", "verification_uri_complete": link, "interval": 5, "expires_in": 300}
		r := newLoginRig(t, d, []func(http.ResponseWriter){success})
		err := r.a.Login(context.Background(), LoginOptions{Out: r.out})
		if wizerr.CodeOf(err) != wizerr.HTTPError {
			t.Errorf("%s: want HTTP_ERROR, got %v", name, err)
		}
		if out := r.out.String(); strings.Contains(out, "attacker") || strings.Contains(out, "Open this URL") {
			t.Errorf("%s: the link was shown: %q", name, out)
		}
		if _, serr := os.Stat(r.e.h.Cache); serr == nil {
			t.Errorf("%s: a login went on after a refused link", name)
		}
	}
	// the host of the plain verification_uri is checked the same way, and app.wiz.io and its sub-domains pass
	for _, ok := range []string{"https://app.wiz.io/device?code=ABC", "https://auth.app.wiz.io/device", "https://APP.WIZ.IO:443/device"} {
		d := map[string]any{"device_code": "DC", "verification_uri": ok, "interval": 5, "expires_in": 300}
		r := newLoginRig(t, d, []func(http.ResponseWriter){success})
		if err := r.a.Login(context.Background(), LoginOptions{Out: r.out}); err != nil || !strings.Contains(r.out.String(), ok) {
			t.Errorf("%s: %v %q", ok, err, r.out.String())
		}
	}
}
