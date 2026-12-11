// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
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
	if os.Getenv("WIZ_RATE_TEST_CHILD") != "" {
		os.Exit(rateChild())
	}
	os.Exit(testutil.Main(m))
}

const apiURL = "https://api.us1.app.wiz.io/graphql"

var okBody = map[string]any{"data": map[string]any{"x": 1}}

// tok is a TokenSource double: counts calls, can rotate the token on refresh.
type tok struct {
	mu        sync.Mutex
	tokens    []string
	i         int
	refreshes int
	stale     []string
	tokenCall int
	refreshFn func() error
}

func newTok() *tok {
	return &tok{tokens: []string{"eyJhbGciOiJub25lIn0.eyJhIjoxfQ.T1", "eyJhbGciOiJub25lIn0.eyJhIjoyfQ.T2", "eyJhbGciOiJub25lIn0.eyJhIjozfQ.T3"}}
}

func (k *tok) AccessToken(ctx context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.tokenCall++
	return k.tokens[k.i], nil
}

func (k *tok) ForceRefresh(ctx context.Context, stale string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.refreshes++
	k.stale = append(k.stale, stale)
	if k.refreshFn != nil {
		if err := k.refreshFn(); err != nil {
			return "", err
		}
	}
	k.i = min(k.i+1, len(k.tokens)-1)
	return k.tokens[k.i], nil
}

type rig struct {
	t      *testing.T
	f      *testutil.Fake
	tr     *Transport
	tok    *tok
	sleeps []time.Duration
	mu     sync.Mutex
}

func newRig(t *testing.T) *rig {
	t.Helper()
	testutil.NewHome(t) // config.json routes this process through the fake
	testutil.Default.Reset()
	t.Cleanup(testutil.Default.Reset)
	r := &rig{t: t, f: testutil.Default, tok: newTok()}
	r.tr = New(r.tok, func() (string, error) { return apiURL, nil }, nil)
	r.tr.sleep = func(ctx context.Context, d time.Duration) error {
		r.mu.Lock()
		r.sleeps = append(r.sleeps, d)
		r.mu.Unlock()
		return nil
	}
	return r
}

// script answers the n-th request with the n-th handler (the last one repeats).
func (r *rig) script(hs ...http.HandlerFunc) {
	var n int32
	r.f.Handle(func(w http.ResponseWriter, req *http.Request) {
		i := int(atomic.AddInt32(&n, 1)) - 1
		if i >= len(hs) {
			i = len(hs) - 1
		}
		hs[i](w, req)
	})
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }
}
func jsonResp(code int, v any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, code, v) }
}
func rawResp(code int, ct, body string, hdr ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Set(hdr[i], hdr[i+1])
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
}
func dropConn(w http.ResponseWriter, r *http.Request) {
	c, _, _ := w.(http.Hijacker).Hijack()
	_ = c.Close()
}

func (r *rig) gql(q string) (json.RawMessage, error) {
	return r.tr.Gql(context.Background(), q, nil, nil)
}

func (r *rig) authHeaders() []string {
	var out []string
	for _, q := range r.f.Requests() {
		out = append(out, q.Header.Get("Authorization"))
	}
	return out
}

func wantErr(t *testing.T, err error, code wizerr.Code, kind string) *wizerr.Error {
	t.Helper()
	e := wizerr.Of(err)
	if e == nil || e.Code != code || (kind != "" && e.Kind() != kind) {
		t.Fatalf("want %s/%s, got %v", code, kind, err)
	}
	return e
}

// ---- carried-over behaviour ---------------------------------------------------------------------------------------------------
func TestSuccessReturnsDataAndSendsOneGatedPost(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(200, okBody))
	data, err := r.tr.Gql(context.Background(), "query Q { x }", json.RawMessage(`{"a": 1}`), nil)
	if err != nil || string(data) != `{"x":1}` {
		t.Fatalf("%s %v", data, err)
	}
	reqs := r.f.Requests()
	if len(reqs) != 1 || reqs[0].Method != "POST" || reqs[0].Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%+v", reqs)
	}
	if got := string(reqs[0].Body); got != `{"query":"query Q { x }","variables":{"a":1}}` {
		t.Fatalf("%s", got)
	}
	if reqs[0].Header.Get("Authorization") != "Bearer "+r.tok.tokens[0] {
		t.Fatal("wrong bearer")
	}
}

func TestGateRefusalHappensBeforeAnyTokenFetchOrRequest(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(200, okBody))
	for _, doc := range []string{"mutation { x }", "query { a } mutation { b }", "subscription { a }", "{ a", ""} {
		if _, err := r.gql(doc); wizerr.CodeOf(err) != wizerr.ReadOnlyRefused {
			t.Errorf("%q: %v", doc, err)
		}
	}
	if r.tok.tokenCall != 0 || len(r.f.Requests()) != 0 {
		t.Fatalf("a token was fetched (%d) or a request sent (%d)", r.tok.tokenCall, len(r.f.Requests()))
	}
}

func TestVariablesAndOperationNameAreCheckedBeforeAnything(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(200, okBody))
	name := "Other"
	if _, err := r.tr.Gql(context.Background(), "query Q { x }", nil, &name); wizerr.CodeOf(err) != wizerr.ReadOnlyRefused {
		t.Fatalf("%v", err)
	}
	if _, err := r.tr.Gql(context.Background(), "query Q { x }", json.RawMessage(`[1]`), nil); wizerr.CodeOf(err) != wizerr.ReadOnlyRefused {
		t.Fatalf("%v", err)
	}
	if r.tok.tokenCall != 0 {
		t.Fatal("token fetched")
	}
}

func TestRejectedAPIURLNeverReachesTheWire(t *testing.T) {
	for _, bad := range []string{"https://evil.com/graphql", "http://api.us17.app.wiz.io/graphql", "https://api.us17.app.wiz.io.evil.com/graphql", "https://api.us1.app.wiz.io@evil.com/graphql", ""} {
		r := newRig(t)
		r.script(jsonResp(200, okBody))
		r.tr.apiURL = func() (string, error) { return bad, nil }
		if _, err := r.gql("{ a }"); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("%q: %v", bad, err)
		}
		if len(r.f.Requests()) != 0 || len(r.f.Connects()) != 0 {
			t.Errorf("%q: traffic %v", bad, r.f.Connects())
		}
	}
	r := newRig(t)
	r.tr.apiURL = func() (string, error) { return "", wizerr.New(wizerr.ConfigInvalid, "no endpoint") }
	if _, err := r.gql("{ a }"); err == nil {
		t.Fatal("an apiURL error was swallowed")
	}
}

func TestATokenSourceErrorIsReturned(t *testing.T) {
	r := newRig(t)
	r.tr.tokens = failingTokens{}
	if _, err := r.gql("{ a }"); wizerr.CodeOf(err) != wizerr.AuthRequired {
		t.Fatalf("%v", err)
	}
}

type failingTokens struct{}

func (failingTokens) AccessToken(context.Context) (string, error) {
	return "", wizerr.New(wizerr.AuthRequired, "no token").WithDetail("kind", "not_authenticated")
}
func (failingTokens) ForceRefresh(context.Context, string) (string, error) {
	return "", wizerr.New(wizerr.AuthRequired, "no refresh").WithDetail("kind", "refresh_failed")
}

// ---- gateway -----------------------------------------------------------------------------------------------------------------
func TestGatewayBlockFailsFastAndNeverRefreshes(t *testing.T) {
	for _, code := range []int{401, 403, 407} {
		r := newRig(t)
		r.script(rawResp(code, "text/html", "<html>NTLM</html>", "Via", "1.1 proxy"))
		_, err := r.gql("{ a }")
		e := wantErr(t, err, wizerr.GatewayBlock, "")
		if len(r.f.Requests()) != 1 || r.tok.refreshes != 0 || len(r.sleeps) != 0 {
			t.Fatalf("%d: %d requests, %d refreshes, sleeps %v", code, len(r.f.Requests()), r.tok.refreshes, r.sleeps)
		}
		if !strings.Contains(e.Message, "1.1 proxy") || e.Detail["where"] != "graphql" {
			t.Fatalf("%+v", e)
		}
	}
}

func TestGatewayChecksRunBeforeTheJSON401Branch(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(401, "application/json", "{}", "WWW-Authenticate", "NTLM"))
	wantErr(t, mustErr(r.gql("{ a }")), wizerr.GatewayBlock, "")
	if r.tok.refreshes != 0 {
		t.Fatal("refreshed")
	}
}

func mustErr(_ json.RawMessage, err error) error { return err }

// ---- 401 and the forced refresh -----------------------------------------------------------------------------------
func TestWizJSON401TriggersExactlyOneForcedRefreshThenSuccess(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(401, map[string]any{"e": 1}), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil {
		t.Fatal(err)
	}
	if r.tok.refreshes != 1 || r.tok.stale[0] != r.tok.tokens[0] {
		t.Fatalf("refreshes %d stale %v", r.tok.refreshes, r.tok.stale)
	}
	h := r.authHeaders()
	if len(h) != 2 || h[0] == h[1] || h[1] != "Bearer "+r.tok.tokens[1] {
		t.Fatalf("%v", h)
	}
}

func TestSecond401AfterRefreshIsAuthRequiredNotNineMoreRetries(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(401, map[string]any{"e": 1}))
	_, err := r.gql("{ a }")
	wantErr(t, err, wizerr.AuthRequired, "rejected")
	if len(r.f.Requests()) != 2 || r.tok.refreshes != 1 {
		t.Fatalf("%d requests, %d refreshes", len(r.f.Requests()), r.tok.refreshes)
	}
}

func TestForcedRefreshRechecksTheHostBeforeTheRetryAndTheTokenNeverReachesIt(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(401, map[string]any{"e": 1}), jsonResp(200, okBody))
	calls := 0
	r.tr.apiURL = func() (string, error) {
		calls++
		if calls == 1 {
			return apiURL, nil // the first resolution is good
		}
		return "https://evil.example.com/graphql", nil // the cache or the claim changed during the refresh
	}
	_, err := r.gql("{ a }")
	wantErr(t, err, wizerr.ConfigInvalid, "")
	if len(r.f.Requests()) != 1 {
		t.Fatalf("a retry was sent after the host check failed: %d", len(r.f.Requests()))
	}
	for _, h := range r.f.Connects() {
		if strings.Contains(h, "evil") {
			t.Fatalf("connected to %s", h)
		}
	}
	for _, q := range r.f.Requests() {
		if strings.Contains(q.Header.Get("Authorization"), r.tok.tokens[1]) {
			t.Fatal("the refreshed token was sent")
		}
	}
}

func TestRefreshErrorsAreReturnedAndAMalformedRefreshedTokenIsRefused(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(401, map[string]any{}))
	r.tok.refreshFn = func() error {
		return wizerr.New(wizerr.AuthRequired, "refresh failed").WithDetail("kind", "refresh_failed")
	}
	wantErr(t, mustErr(r.gql("{ a }")), wizerr.AuthRequired, "refresh_failed")
	r = newRig(t)
	r.script(jsonResp(401, map[string]any{}), jsonResp(200, okBody))
	r.tok.tokens[1] = "bad token\n"
	wantErr(t, mustErr(r.gql("{ a }")), wizerr.AuthRequired, "bad_token")
	if len(r.f.Requests()) != 1 {
		t.Fatalf("a request carried a malformed token: %d", len(r.f.Requests()))
	}
}

func TestAMalformedTokenIsRefusedBeforeAnyRequest(t *testing.T) {
	for _, bad := range []string{"bad token", "a.b.c\n", " a.b.c", "a.b.c\r\nX: 1"} {
		r := newRig(t)
		r.tok.tokens[0] = bad
		r.script(jsonResp(200, okBody))
		wantErr(t, mustErr(r.gql("{ a }")), wizerr.AuthRequired, "bad_token")
		if len(r.f.Requests()) != 0 {
			t.Errorf("%q was sent", bad)
		}
	}
}

// ---- 429 ----------------------------------------------------------------------------------------------------------------------------
func TestRetryAfterInteger(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(429, "", "", "Retry-After", "7"), rawResp(429, "", "", "Retry-After", "999"), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.sleeps, []time.Duration{7 * time.Second, 30 * time.Second}) {
		t.Fatalf("%v", r.sleeps)
	}
}

func TestRetryAfterHTTPDate(t *testing.T) {
	r := newRig(t)
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	r.tr.now = func() time.Time { return now }
	r.script(rawResp(429, "", "", "Retry-After", now.Add(12*time.Second).Format(http.TimeFormat)),
		rawResp(429, "", "", "Retry-After", now.Add(-time.Hour).Format(http.TimeFormat)), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.sleeps, []time.Duration{12 * time.Second, 0}) {
		t.Fatalf("%v", r.sleeps)
	}
}

func TestRetryAfterMissingOrGarbageFallsBackToTheBackoff(t *testing.T) {
	r := newRig(t)
	r.script(status(429), rawResp(429, "", "", "Retry-After", "soon"), rawResp(429, "", "", "Retry-After", "-5"), rawResp(429, "", "", "Retry-After", "²"), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if !reflect.DeepEqual(r.sleeps, want) {
		t.Fatalf("%v", r.sleeps)
	}
}

func TestParseRetryAfterUnit(t *testing.T) {
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		v       string
		present bool
		attempt int
		want    time.Duration
	}{
		{"", false, 3, 8 * time.Second}, {"5", true, 0, 5 * time.Second}, {" 5 ", true, 0, 5 * time.Second}, {"0", true, 0, 0},
		{"99999999999999999999999", true, 0, config.BackoffCap}, {"abc", true, 2, 4 * time.Second}, {"", true, 1, 2 * time.Second},
		{"Wed, 11 Nov 2026 12:00:10 GMT", true, 0, 10 * time.Second}, {"Wed, 11 Nov 2026 11:00:00 GMT", true, 0, 0},
		{"Wednesday, 11-Nov-26 12:00:05 GMT", true, 0, 5 * time.Second}, {"1.5", true, 2, 4 * time.Second}, {"٥", true, 1, 2 * time.Second},
		{"", true, 100, time.Duration(1<<20) * time.Second},
	}
	for _, c := range cases {
		if got := ParseRetryAfter(c.v, c.present, c.attempt, now); got != c.want {
			t.Errorf("%q: %v want %v", c.v, got, c.want)
		}
	}
}

func TestA429ConsumesAttemptsThenExhausts(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(429, "", "", "Retry-After", "0"))
	_, err := r.gql("{ a }")
	wantErr(t, err, wizerr.RetryExhausted, "exhausted")
	if len(r.f.Requests()) != 10 {
		t.Fatalf("%d attempts", len(r.f.Requests()))
	}
}

// ---- 5xx, bad JSON, network ----------------------------------------------------------------------------------------------------
func TestFiveXXRetriesWithBackoffThenSucceeds(t *testing.T) {
	r := newRig(t)
	r.script(status(500), status(502), status(503), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.sleeps, []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Fatalf("%v", r.sleeps)
	}
}

func TestFiveXXExhaustedAfterTenAttemptsWithCappedBackoff(t *testing.T) {
	r := newRig(t)
	r.script(status(500))
	_, err := r.gql("{ a }")
	e := wantErr(t, err, wizerr.RetryExhausted, "http5xx")
	if e.Message != "Wiz returned HTTP 500 after 10 attempts." || len(r.f.Requests()) != 10 {
		t.Fatalf("%q %d", e.Message, len(r.f.Requests()))
	}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30, 30}
	for i, w := range want {
		if r.sleeps[i] != w*time.Second {
			t.Fatalf("%v", r.sleeps)
		}
	}
	if len(r.sleeps) != 9 {
		t.Fatalf("no sleep after the last attempt: %v", r.sleeps)
	}
}

func TestBadJSONIsRetriedThenSucceedsOrExhausts(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(200, "application/json", "{trunc"), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil || len(r.f.Requests()) != 2 {
		t.Fatalf("%v", err)
	}
	r = newRig(t)
	r.script(rawResp(200, "application/json", "{trunc"))
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.RetryExhausted, "bad_json")
	if e.Message != "Wiz returned an unparseable response after retries." {
		t.Fatal(e.Message)
	}
}

func TestNetworkErrorsRetryThenSucceedOrExhaustWithASanitizedMessage(t *testing.T) {
	r := newRig(t)
	r.script(dropConn, dropConn, jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil || len(r.sleeps) != 2 {
		t.Fatalf("%v %v", err, r.sleeps)
	}
	r = newRig(t)
	r.script(dropConn)
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.RetryExhausted, "network")
	if !strings.HasPrefix(e.Message, "Network error talking to Wiz after 10 attempts: ") || strings.Contains(e.Message, r.tok.tokens[0]) {
		t.Fatal(e.Message)
	}
	if len(r.f.Requests()) != 10 {
		t.Fatalf("%d", len(r.f.Requests()))
	}
}

func TestATimeoutIsRetriedAsAClass(t *testing.T) {
	r := newRig(t)
	r.tr.timeout = 40 * time.Millisecond
	r.tr.maxAttempts = 2
	r.script(func(w http.ResponseWriter, q *http.Request) { time.Sleep(300 * time.Millisecond) })
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.RetryExhausted, "network")
	if !strings.HasSuffix(e.Message, "Timeout") {
		t.Fatal(e.Message)
	}
}

// ---- 4xx, shapes ---------------------------------------------------------------------------------------------------------------------
func TestA4xxBodyIsSurfacedNotRetried(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(400, map[string]any{"errors": []any{map[string]any{"message": "Field 'bogus' is not defined"}}}))
	_, err := r.gql("{ a }")
	e := wantErr(t, err, wizerr.HTTPError, "graphql_http")
	if len(r.f.Requests()) != 1 || e.Detail["status"] != 400 {
		t.Fatalf("%d %+v", len(r.f.Requests()), e.Detail)
	}
	want := testutil.ErrorCases(t)["http.graphql_4xx"]
	if e.Message != want.Error.Message || e.Detail["body"] != want.Error.Detail["body"] {
		t.Fatalf("%q\n%q", e.Detail["body"], want.Error.Detail["body"])
	}
}

func Test4xxBodyIsSanitizedAndCapped(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(400, "application/json", `{"errors":[{"message":"bad \u001b[31m field é"}]}`))
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.HTTPError, "graphql_http")
	body := e.Detail["body"].(string)
	for i := 0; i < len(body); i++ {
		if c := body[i]; c != '\n' && (c < 0x20 || c >= 0x7f) {
			t.Fatalf("raw byte %#x in %q", c, body)
		}
	}
	r = newRig(t)
	r.script(rawResp(400, "text/plain", "plain\x1b[2J failure"+strings.Repeat("x", 6000)))
	e = wantErr(t, mustErr(r.gql("{ a }")), wizerr.HTTPError, "graphql_http")
	if b := e.Detail["body"].(string); strings.ContainsRune(b, 0x1b) || len(b) > 4096+len("...[truncated]") || !strings.Contains(b, `\x1b`) {
		t.Fatalf("%d %q", len(b), b[:40])
	}
}

// json.Indent used to copy whitespace that follows the value, so a 4xx body of `{"a":1}` plus CR and TAB reached the
// error detail raw.
func Test4xxBodyWithTrailingWhitespaceHasNoRawCRorTab(t *testing.T) {
	for _, raw := range []string{"{\"a\":1}\r\r\t\t ", "{\"a\":1}\r\n", "\r\t{\"errors\":[{\"message\":\"m\"}]}\t\r"} {
		r := newRig(t)
		r.script(rawResp(400, "application/json", raw))
		e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.HTTPError, "graphql_http")
		body := e.Detail["body"].(string)
		if strings.ContainsAny(body, "\r\t") || strings.HasSuffix(body, " ") || strings.HasSuffix(body, "\n") {
			t.Errorf("body %q gave %q", raw, body)
		}
	}
}

func Test4xxDeeplyNestedBodyIsTypedAndCapped(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(400, "application/json", strings.Repeat("[", 20000)+strings.Repeat("]", 20000)))
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.HTTPError, "graphql_http")
	if b := e.Detail["body"].(string); len(b) > 4096+len("...[truncated]") {
		t.Fatalf("%d", len(b))
	}
}

func TestGraphQLErrorsWithPartialDataIsAFailure(t *testing.T) {
	r := newRig(t)
	errs := []any{map[string]any{"message": "boom", "path": []any{"a"}}}
	r.script(jsonResp(200, map[string]any{"errors": errs, "data": map[string]any{"partial": 1}}))
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.GraphQLError, "")
	want := testutil.ErrorCases(t)["graphql.errors"]
	if e.Message != want.Error.Message || e.Detail["body"] != want.Error.Detail["body"] {
		t.Fatalf("%q", e.Detail["body"])
	}
	if len(r.f.Requests()) != 1 {
		t.Fatal("retried")
	}
}

func TestResponseShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		kind string
		code wizerr.Code
		data string
	}{
		{"data null", `{"data":null}`, "", "", "null"},
		{"empty errors list is not an error", `{"errors":[],"data":{"a":1}}`, "", "", `{"a":1}`},
		{"errors null", `{"errors":null,"data":{"a":1}}`, "", "", `{"a":1}`},
		{"errors empty object", `{"errors":{},"data":{"a":1}}`, "", "", `{"a":1}`},
		{"errors false", `{"errors":false,"data":{"a":1}}`, "", "", `{"a":1}`},
		{"errors empty string", `{"errors":"","data":{"a":1}}`, "", "", `{"a":1}`},
		{"errors zero", `{"errors":0,"data":{"a":1}}`, "", "", `{"a":1}`},
		{"errors a string", `{"errors":"boom","data":null}`, "", wizerr.GraphQLError, ""},
		{"errors an object", `{"errors":{"m":1}}`, "", wizerr.GraphQLError, ""},
		{"neither", `{"extensions":{}}`, "response", wizerr.HTTPError, ""},
		{"empty object", `{}`, "response", wizerr.HTTPError, ""},
		{"array", `[{"data":1}]`, "response", wizerr.HTTPError, ""},
		{"scalar", `5`, "response", wizerr.HTTPError, ""},
		{"string", `"x"`, "response", wizerr.HTTPError, ""},
		{"null", `null`, "response", wizerr.HTTPError, ""},
		{"nested key order and large ints are preserved", `{"data":{"z":1,"a":12345678901234567890}}`, "", "", `{"z":1,"a":12345678901234567890}`},
	}
	for _, c := range cases {
		r := newRig(t)
		r.script(rawResp(200, "application/json", c.body))
		data, err := r.gql("{ a }")
		if c.code == "" {
			if err != nil || string(data) != c.data {
				t.Errorf("%s: %s %v", c.name, data, err)
			}
			continue
		}
		e := wizerr.Of(err)
		if e == nil || e.Code != c.code || e.Kind() != c.kind {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestDeeplyNestedSuccessResponseBecomesATypedError(t *testing.T) {
	r := newRig(t)
	r.script(rawResp(200, "application/json", `{"data":`+strings.Repeat("[", 20000)+strings.Repeat("]", 20000)+`}`))
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.LimitExceeded, "")
	if len(r.f.Requests()) != 1 || !strings.Contains(e.Message, "too deeply nested") {
		t.Fatalf("%v", e)
	}
}

func TestRedirectAndOversizeAreTypedAndNotRetried(t *testing.T) {
	r := newRig(t)
	r.script(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Location", "https://evil.example.com/")
		w.WriteHeader(302)
	})
	wantErr(t, mustErr(r.gql("{ a }")), wizerr.RedirectBlocked, "")
	if len(r.f.Requests()) != 1 {
		t.Fatal("retried a redirect")
	}
	// an oversize response is refused from its declared length, before anything is read
	r = newRig(t)
	r.script(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(config.MaxResponseBytes+1))
		w.WriteHeader(200)
		_, _ = w.Write([]byte("x"))
	})
	e := wantErr(t, mustErr(r.gql("{ a }")), wizerr.LimitExceeded, "")
	want := testutil.ErrorCases(t)["limit.response"]
	if e.Message != "response larger than "+strconv.Itoa(config.MaxResponseBytes+0)+" bytes" || want.Error.Message != e.Message {
		t.Fatalf("%q vs %q", e.Message, want.Error.Message)
	}
	if len(r.f.Requests()) != 1 {
		t.Fatal("retried")
	}
}

// ---- request shape -------------------------------------------------------------------------------------------------------------
func TestDocumentBytesSentAreIdenticalOnEveryRetry(t *testing.T) {
	r := newRig(t)
	r.script(status(500), dropConn, rawResp(200, "application/json", "{bad"), jsonResp(200, okBody))
	doc := "query Q($f: F) { a(filterBy: $f) { id } }"
	if _, err := r.tr.Gql(context.Background(), doc, json.RawMessage(`{"f": {"x": [1, 2]}}`), nil); err != nil {
		t.Fatal(err)
	}
	reqs := r.f.Requests()
	if len(reqs) != 4 {
		t.Fatalf("%d", len(reqs))
	}
	for _, q := range reqs[1:] {
		if string(q.Body) != string(reqs[0].Body) {
			t.Fatal("a retry sent different bytes")
		}
	}
	var body struct{ Query string }
	_ = json.Unmarshal(reqs[0].Body, &body)
	if body.Query != doc {
		t.Fatal("document changed")
	}
}

func TestEveryRequestIsAPOSTWithFixedHeadersAndOnlyTheSinkSetsThem(t *testing.T) {
	r := newRig(t)
	r.script(jsonResp(200, okBody))
	_, _ = r.gql("{ a }")
	for _, q := range r.f.Requests() {
		if q.Method != "POST" || q.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%+v", q)
		}
	}
}

// ---- deadline ---------------------------------------------------------------------------------------------------------------------------
func TestTheOverallDeadlineEndsTheCallAsDEADLINE(t *testing.T) {
	r := newRig(t)
	r.script(status(500))
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	r.tr.sleep = func(c context.Context, d time.Duration) error {
		n++
		if n == 2 {
			cancel()
		}
		return SleepCtx(c, 0)
	}
	_, err := r.tr.Gql(ctx, "{ a }", nil, nil)
	wantErr(t, err, wizerr.Deadline, "")
	if len(r.f.Requests()) > 3 {
		t.Fatalf("kept going after the deadline: %d requests", len(r.f.Requests()))
	}
	// an already-expired context: no request is made
	r = newRig(t)
	r.script(jsonResp(200, okBody))
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel2()
	time.Sleep(time.Millisecond)
	wantErr(t, mustErr(r.tr.Gql(ctx2, "{ a }", nil, nil)), wizerr.Deadline, "")
	if len(r.f.Requests()) != 0 {
		t.Fatal("request after the deadline")
	}
}

func TestSleepCtxHonoursTheContext(t *testing.T) {
	if err := SleepCtx(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if err := SleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wantErr(t, SleepCtx(ctx, time.Hour), wizerr.Deadline, "")
}

func TestBackoffIsCapped(t *testing.T) {
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		if got := backoff(i); got != want*time.Second {
			t.Errorf("%d: %v", i, got)
		}
	}
	if backoff(1000) != 30*time.Second {
		t.Fatal("no overflow")
	}
}

func TestTruthy(t *testing.T) {
	for _, s := range []string{"", "null", "false", "0", `""`, "[]", "{}", "0.0", "0e5"} {
		if truthy(json.RawMessage(s)) {
			t.Errorf("%q should be falsy", s)
		}
	}
	for _, s := range []string{"true", "1", `"x"`, "[1]", `{"a":1}`, "-1", "0.5"} {
		if !truthy(json.RawMessage(s)) {
			t.Errorf("%q should be truthy", s)
		}
	}
	_ = strconv.Itoa
}
