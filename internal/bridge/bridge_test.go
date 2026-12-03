package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
	"github.com/HanselGray/wiz-graph-ql-client/python"
)

func TestMain(m *testing.M) { os.Exit(testutil.Main(m)) }

const api = "https://api.us17.app.wiz.io/graphql"

type result struct {
	status int
	stdout string
	stderr string
}

type rig struct {
	t        *testing.T
	h        *testutil.Home
	f        *testutil.Fake
	deadline time.Duration
}

func newRig(t *testing.T) *rig {
	t.Helper()
	h := testutil.NewHome(t)
	testutil.Default.Reset()
	t.Cleanup(testutil.Default.Reset)
	h.WriteCache(t, testutil.GoodCache("B", api))
	return &rig{t: t, h: h, f: testutil.Default, deadline: 20 * time.Second}
}

func (r *rig) run(op, stdin string, args ...string) result {
	var out, errb bytes.Buffer
	h := &Handler{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Deadline: r.deadline}
	st := h.Run(op, args)
	return result{st, out.String(), errb.String()}
}

type envelope struct {
	Protocol int             `json:"protocol"`
	OK       bool            `json:"ok"`
	Data     json.RawMessage `json:"data"`
	APIURL   string          `json:"api_url"`
	Error    *struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Detail  map[string]any `json:"detail"`
	} `json:"error"`
}

func (r result) env(t *testing.T) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal([]byte(r.stdout), &e); err != nil {
		t.Fatalf("stdout is not an envelope: %q (%v)", r.stdout, err)
	}
	if e.Protocol != 1 {
		t.Fatalf("protocol %d", e.Protocol)
	}
	for i := 0; i < len(r.stdout); i++ {
		if c := r.stdout[i]; c >= 0x7f || (c < 0x20 && c != '\n') {
			t.Fatalf("the envelope is not pure ASCII text: byte %#x in %q", c, r.stdout)
		}
	}
	return e
}

func (r result) fail(t *testing.T, code wizerr.Code) envelope {
	t.Helper()
	e := r.env(t)
	if e.OK || e.Error == nil || e.Error.Code != string(code) || r.status != wizerr.ExitStatus(code) {
		t.Fatalf("want %s (exit %d), got status %d, stdout %q, stderr %q", code, wizerr.ExitStatus(code), r.status, r.stdout, r.stderr)
	}
	if !strings.HasPrefix(r.stderr, "wiz-graph-client: "+string(code)+": ") || strings.Count(r.stderr, "\n") != 1 {
		t.Fatalf("stderr is not one human line: %q", r.stderr)
	}
	return e
}

func gqlReq(query string, extra string) string {
	q, _ := json.Marshal(query)
	return `{"protocol":1,"api_url":"` + api + `","query":` + string(q) + extra + `}`
}

// ---- gql ----------------------------------------------------------------------------------------------------------------------------
func TestGQLSuccessReturnsDataInAnASCIIEnvelope(t *testing.T) {
	r := newRig(t)
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) {
		testutil.JSON(w, 200, map[string]any{"data": map[string]any{"name": "tieng Viet é", "ctl": "\x1b[31m\u2028", "n": json.Number("12345678901234567890")}})
	})
	res := r.run("gql", gqlReq("query { a }", `,"variables":{"first":10}`))
	if res.status != 0 || res.stderr != "" {
		t.Fatalf("%d %q %q", res.status, res.stdout, res.stderr)
	}
	e := res.env(t)
	if !e.OK || e.Error != nil {
		t.Fatal(res.stdout)
	}
	var data map[string]any
	d := json.NewDecoder(bytes.NewReader(e.Data))
	d.UseNumber()
	if err := d.Decode(&data); err != nil || data["name"] != "tieng Viet é" || data["ctl"] != "\x1b[31m\u2028" || data["n"].(json.Number).String() != "12345678901234567890" {
		t.Fatalf("%v %v", data, err)
	}
	reqs := r.f.Requests()
	if len(reqs) != 1 || string(reqs[0].Body) != `{"query":"query { a }","variables":{"first":10}}` {
		t.Fatalf("%+v", reqs)
	}
}

func TestGQLSendsTheBridgeAPIURLOnlyAfterValidationAndNeverPersistsIt(t *testing.T) {
	r := newRig(t)
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	before := r.h.ReadCache(t)
	other := `{"protocol":1,"api_url":"https://api.eu3.app.wiz.io/graphql","query":"{ a }"}`
	if res := r.run("gql", other); res.status != 0 {
		t.Fatalf("%v", res)
	}
	if r.f.Requests()[0].Host != "api.eu3.app.wiz.io" {
		t.Fatalf("%v", r.f.Requests()[0].Host)
	}
	after := r.h.ReadCache(t)
	if after["api_url"] != before["api_url"] {
		t.Fatalf("a bridge call persisted its api_url: %v", after["api_url"])
	}
	// no api_url in the request: resolved from the cache, in the binary
	r.f.Reset()
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	if res := r.run("gql", `{"protocol":1,"query":"{ a }"}`); res.status != 0 {
		t.Fatalf("%v", res)
	}
	// a foreign host never reaches the wire
	r.f.Reset()
	for _, bad := range []string{"https://evil.com/graphql", "http://api.us17.app.wiz.io/graphql", "https://api.us17.app.wiz.io.evil.com/graphql", ""} {
		res := r.run("gql", `{"protocol":1,"api_url":"`+bad+`","query":"{ a }"}`)
		res.fail(t, wizerr.ConfigInvalid)
	}
	if len(r.f.Requests()) != 0 || len(r.f.Connects()) != 0 {
		t.Fatal("traffic left for a rejected host")
	}
}

func TestGQLMutationIsRefusedAndNothingIsSent(t *testing.T) {
	r := newRig(t)
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	for _, doc := range []string{"mutation { deleteThing(id: 1) { id } }", "query { a } mutation { b }", "subscription { a }", "{ a", "type A { a: Int }", "fragment F on T { a }"} {
		e := r.run("gql", gqlReq(doc, "")).fail(t, wizerr.ReadOnlyRefused)
		if !strings.Contains(e.Error.Message, "document refused") {
			t.Fatalf("%q", e.Error.Message)
		}
	}
	// operation_name that selects the mutation of a two-operation document
	r.run("gql", gqlReq("query A { a } mutation B { b }", `,"operation_name":"B"`)).fail(t, wizerr.ReadOnlyRefused)
	if len(r.f.Requests()) != 0 {
		t.Fatalf("%d requests left the process", len(r.f.Requests()))
	}
	// the message carries the old word the shim test looks for
	e := r.run("gql", gqlReq("mutation { x }", "")).fail(t, wizerr.ReadOnlyRefused)
	if !strings.Contains(e.Error.Message, "not allowed") {
		t.Fatal(e.Error.Message)
	}
}

func TestGQLErrorsMapToTheFixtureEnvelopes(t *testing.T) {
	old := testutil.OldCases(t)
	r := newRig(t)
	cases := []struct {
		id      string
		handler http.HandlerFunc
		code    wizerr.Code
	}{
		{"http.graphql_4xx", func(w http.ResponseWriter, q *http.Request) {
			testutil.JSON(w, 400, map[string]any{"errors": []any{map[string]any{"message": "Field 'bogus' is not defined"}}})
		}, wizerr.HTTPError},
		{"graphql.errors", func(w http.ResponseWriter, q *http.Request) {
			testutil.JSON(w, 200, map[string]any{"errors": []any{map[string]any{"message": "boom", "path": []any{"a"}}}, "data": nil})
		}, wizerr.GraphQLError},
		{"gateway.graphql", func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Via", "1.1 proxy")
			w.WriteHeader(401)
		}, wizerr.GatewayBlock},
		{"redirect", func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Location", "https://evil.example.com/")
			w.WriteHeader(302)
		}, wizerr.RedirectBlocked},
	}
	for _, c := range cases {
		r.f.Reset()
		r.f.Handle(c.handler)
		e := r.run("gql", gqlReq("query { a }", "")).fail(t, c.code)
		want := old[c.id].Error
		if e.Error.Message != want.Message {
			t.Errorf("%s message:\n got %q\nwant %q", c.id, e.Error.Message, want.Message)
		}
		for k, v := range want.Detail {
			if got := e.Error.Detail[k]; toJSON(got) != toJSON(v) {
				t.Errorf("%s detail %s: got %v want %v", c.id, k, got, v)
			}
		}
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestAuthRequiredEnvelopesCarryTheKind(t *testing.T) {
	r := newRig(t)
	_ = os.Remove(r.h.Cache)
	e := r.run("gql", gqlReq("{ a }", "")).fail(t, wizerr.AuthRequired)
	if e.Error.Detail["kind"] != "not_authenticated" || e.Error.Message != testutil.OldCases(t)["auth.not_authenticated"].Error.Message {
		t.Fatalf("%+v", e.Error)
	}
	r.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("O"), "client_id": "c"})
	e = r.run("gql", gqlReq("{ a }", "")).fail(t, wizerr.AuthRequired)
	if e.Error.Detail["kind"] != "no_refresh_token" || e.Error.Message != testutil.OldCases(t)["auth.no_refresh_token"].Error.Message {
		t.Fatalf("%+v", e.Error)
	}
	// the refresh happens inside the binary and a gateway answer to it is a GATEWAY_BLOCK with where=refresh
	r.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("O"), "refresh_token": "R", "client_id": "c"})
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Via", "1.1 proxy")
		w.WriteHeader(403)
	})
	e = r.run("gql", gqlReq("{ a }", "")).fail(t, wizerr.GatewayBlock)
	want := testutil.OldCases(t)["gateway.refresh"].Error
	if e.Error.Message != want.Message || e.Error.Detail["where"] != "refresh" {
		t.Fatalf("%+v", e.Error)
	}
	r.h.WriteCache(t, map[string]any{"access_token": testutil.ExpiredJWT("O"), "refresh_token": "R", "client_id": "c"})
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "wiz-session-id=1")
		w.WriteHeader(401)
		_, _ = w.Write([]byte("Unauthorized"))
	})
	e = r.run("gql", gqlReq("{ a }", "")).fail(t, wizerr.AuthRequired)
	if e.Error.Message != testutil.OldCases(t)["auth.refresh_failed"].Error.Message {
		t.Fatalf("%+v", e.Error)
	}
}

func TestTheDeadlineEndsTheCallAsDEADLINE(t *testing.T) {
	r := newRig(t)
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) { time.Sleep(2 * time.Second) })
	var out, errb bytes.Buffer
	h := &Handler{Stdin: strings.NewReader(gqlReq("{ a }", "")), Stdout: &out, Stderr: &errb, Deadline: 300 * time.Millisecond}
	start := time.Now()
	st := h.Run("gql", nil)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if st != wizerr.ExitStatus(wizerr.Deadline) && st != wizerr.ExitStatus(wizerr.RetryExhausted) {
		t.Fatalf("status %d: %s", st, out.String())
	}
}

// ---- request decoding (the control reader, the control fuzz target) ----------------------------------------------------------------------------
func TestDecoderRejects(t *testing.T) {
	r := newRig(t)
	deep := `{"protocol":1,"query":"{ a }","variables":` + strings.Repeat(`{"a":`, 17) + "1" + strings.Repeat("}", 17) + "}"
	cases := []struct {
		name string
		in   string
		code wizerr.Code
	}{
		{"empty", ``, wizerr.Usage},
		{"not json", `hello`, wizerr.Usage},
		{"array", `[{"protocol":1,"query":"{ a }"}]`, wizerr.Usage},
		{"batch", `[{"protocol":1,"query":"{ a }"},{"protocol":1,"query":"{ b }"}]`, wizerr.Usage},
		{"duplicate key", `{"protocol":1,"query":"{ a }","query":"mutation { b }"}`, wizerr.Usage},
		{"duplicate nested", `{"protocol":1,"query":"{ a }","variables":{"x":1,"x":2}}`, wizerr.Usage},
		{"unknown key", `{"protocol":1,"query":"{ a }","token":"x"}`, wizerr.Usage},
		{"query not a string", `{"protocol":1,"query":5}`, wizerr.Usage},
		{"query missing", `{"protocol":1}`, wizerr.Usage},
		{"query null", `{"protocol":1,"query":null}`, wizerr.Usage},
		{"api_url not a string", `{"protocol":1,"query":"{ a }","api_url":5}`, wizerr.Usage},
		{"operation_name not a string", `{"protocol":1,"query":"{ a }","operation_name":[]}`, wizerr.Usage},
		{"variables an array", `{"protocol":1,"query":"{ a }","variables":[1]}`, wizerr.Usage},
		{"variables a string", `{"protocol":1,"query":"{ a }","variables":"x"}`, wizerr.Usage},
		{"too deep", deep, wizerr.LimitExceeded},
		{"protocol 2", `{"protocol":2,"query":"{ a }"}`, wizerr.ProtocolMismatch},
		{"protocol missing", `{"query":"{ a }"}`, wizerr.ProtocolMismatch},
		{"protocol string", `{"protocol":"1","query":"{ a }"}`, wizerr.Usage},
		{"protocol 1.0", `{"protocol":1.0,"query":"{ a }"}`, wizerr.ProtocolMismatch},
		{"invalid utf-8", "{\"protocol\":1,\"query\":\"{ a \xff }\"}", wizerr.Usage},
		{"NaN", `{"protocol":1,"query":"{ a }","variables":{"x":NaN}}`, wizerr.Usage},
		{"trailing data", `{"protocol":1,"query":"{ a }"} {}`, wizerr.Usage},
		{"oversize", `{"protocol":1,"query":"` + strings.Repeat("x", 2*1024*1024) + `"}`, wizerr.LimitExceeded},
	}
	for _, c := range cases {
		res := r.run("gql", c.in)
		res.fail(t, c.code)
	}
	if len(r.f.Requests()) != 0 {
		t.Fatal("a malformed request produced traffic")
	}
	// at the size limit the request is read (and then refused by the gate for size, not by the reader)
	head, tail := `{"protocol":1,"query":"{ a } #`, `"}`
	atLimit := head + strings.Repeat("x", 2*1024*1024-len(head)-len(tail)) + tail
	if len(atLimit) > 2*1024*1024 {
		t.Fatalf("%d", len(atLimit))
	}
	if _, err := DecodeGQLRequest([]byte(atLimit)); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
}

func TestDecoderAccepts(t *testing.T) {
	good := []string{
		`{"protocol":1,"query":"{ a }"}`,
		`{"protocol":1,"api_url":null,"query":"{ a }","variables":null,"operation_name":null}`,
		`{"protocol":1,"api_url":"https://api.us17.app.wiz.io/graphql","query":"query Q { a }","variables":{"a":{"b":[1,2,{"c":null}]}},"operation_name":"Q"}`,
		` {"protocol" : 1 , "query" : "{ a }" } `,
	}
	for _, g := range good {
		req, err := DecodeGQLRequest([]byte(g))
		if err != nil || req.Query == "" {
			t.Errorf("%s: %v", g, err)
		}
	}
	req, _ := DecodeGQLRequest([]byte(`{"protocol":1,"query":"q","variables":{"big":12345678901234567890}}`))
	if !strings.Contains(string(req.Variables), "12345678901234567890") {
		t.Fatal("a number was rounded")
	}
	if _, err := DecodeAPIURLRequest([]byte(`{"protocol":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAPIURLRequest([]byte(`{"protocol":1,"query":"x"}`)); err == nil {
		t.Fatal("api-url takes no query")
	}
}

func FuzzBridgeDecoder(f *testing.F) {
	for _, s := range []string{
		`{"protocol":1,"query":"{ a }"}`, `{"protocol":1,"api_url":null,"query":"q","variables":{"a":[1]},"operation_name":"x"}`,
		`{"protocol":1,"query":"{ a }","query":"b"}`, `[]`, ``, `{"protocol":2}`, `{"protocol":1,"query":5}`, "{\"protocol\":1,\"query\":\"\xff\"}",
		`{"protocol":1,"query":"{ a }","variables":[1]}`, `{"protocol":1,"query":"{ a }","token":"t"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeGQLRequest(data)
		req2, err2 := DecodeGQLRequest(data)
		if (err == nil) != (err2 == nil) {
			t.Fatal("not deterministic")
		}
		if err != nil {
			e := wizerr.Of(err)
			if e == nil {
				t.Fatalf("untyped error %T", err)
			}
			switch e.Code {
			case wizerr.Usage, wizerr.LimitExceeded, wizerr.ProtocolMismatch:
			default:
				t.Fatalf("unexpected code %s", e.Code)
			}
			if strings.ContainsAny(e.Message, "\x00\x1b\n\r") || len(e.Message) > 300 {
				t.Fatalf("message not clean: %q", e.Message)
			}
			return
		}
		// accepted: the structure is exactly what the protocol allows
		if !json.Valid(data) || req.Query != req2.Query {
			t.Fatalf("accepted something that is not a strict request: %q", data)
		}
		var generic map[string]json.RawMessage
		if json.Unmarshal(data, &generic) != nil {
			t.Fatalf("accepted a non-object: %q", data)
		}
		for k := range generic {
			if !gqlKeys[k] {
				t.Fatalf("accepted unknown key %q", k)
			}
		}
		if len(req.Variables) > 0 {
			s := strings.TrimSpace(string(req.Variables))
			if s != "null" && s[0] != '{' {
				t.Fatalf("variables are neither an object nor null: %s", s)
			}
		}
	})
}

// ---- api-url, version, install, ensure-login, unknown -------------------------------------------------------------------------
func TestAPIURLOp(t *testing.T) {
	r := newRig(t)
	res := r.run("api-url", `{"protocol":1}`)
	if e := res.env(t); res.status != 0 || !e.OK || e.APIURL != api {
		t.Fatalf("%v", res)
	}
	res = r.run("api-url", `{"protocol":1,"api_url":"https://api.eu4.app.wiz.io/graphql"}`)
	if e := res.env(t); e.APIURL != "https://api.eu4.app.wiz.io/graphql" {
		t.Fatalf("%v", res)
	}
	if r.h.ReadCache(t)["api_url"] != api {
		t.Fatal("api-url persisted an explicit value")
	}
	for _, bad := range []string{"https://evil.com/graphql", ""} {
		r.run("api-url", `{"protocol":1,"api_url":"`+bad+`"}`).fail(t, wizerr.ConfigInvalid)
	}
	_ = os.Remove(r.h.Cache)
	e := r.run("api-url", `{"protocol":1}`).fail(t, wizerr.ConfigInvalid)
	if e.Error.Message != testutil.OldCases(t)["config.no_api_url"].Error.Message || e.Error.Detail["kind"] != "no_api_url" {
		t.Fatalf("%+v", e.Error)
	}
	r.run("api-url", `{"protocol":1,"query":"x"}`).fail(t, wizerr.Usage)
	t.Setenv("WIZ_PROFILE", "Bad Profile")
	e = r.run("api-url", `{"protocol":1}`).fail(t, wizerr.ConfigInvalid)
	if !strings.HasPrefix(e.Error.Message, "profile name rejected") {
		t.Fatal(e.Error.Message)
	}
}

func TestVersionOpReportsTheEmbeddedBridgeHash(t *testing.T) {
	r := newRig(t)
	res := r.run("version", "")
	var v map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &v); err != nil || res.status != 0 {
		t.Fatalf("%v %q", err, res.stdout)
	}
	sum := sha256.Sum256(python.BridgeSource)
	if v["bridge_sha256"] != hex.EncodeToString(sum[:]) || v["protocol"].(float64) != 1 || v["ok"] != true || v["version"] == "" || v["revision"] == "" {
		t.Fatalf("%v", v)
	}
	if python.BridgeSHA256() != v["bridge_sha256"] {
		t.Fatal("hash mismatch")
	}
}

func TestInstallWritesTheEmbeddedBridgeCreateExclusive(t *testing.T) {
	r := newRig(t)
	dest := t.TempDir()
	_ = os.Chmod(dest, 0o755)
	res := r.run("install", "", "--dest", dest)
	if res.status != 0 {
		t.Fatalf("%v", res)
	}
	got, err := os.ReadFile(filepath.Join(dest, "bridge.py"))
	if err != nil || !bytes.Equal(got, python.BridgeSource) {
		t.Fatalf("%v", err)
	}
	r.run("install", "", "--dest", dest).fail(t, wizerr.LocalFSRefused) // never replaces
	r.run("install", "").fail(t, wizerr.Usage)
	r.run("install", "", "--dest").fail(t, wizerr.Usage)
	r.run("install", "", "--other", "x").fail(t, wizerr.Usage)
	r.run("install", "", "--dest", filepath.Join(dest, "missing")).fail(t, wizerr.LocalFSRefused)
	_ = os.Chmod(dest, 0o777)
	r.run("install", "", "--dest", dest).fail(t, wizerr.LocalFSRefused)
}

func TestEnsureLoginWithoutATerminalNeverStartsADeviceLogin(t *testing.T) {
	r := newRig(t)
	if res := r.run("ensure-login", ""); res.status != 0 || !res.env(t).OK || len(r.f.Requests()) != 0 {
		t.Fatalf("%v", res)
	}
	_ = os.Remove(r.h.Cache)
	res := r.run("ensure-login", "")
	e := res.fail(t, wizerr.AuthRequired)
	if e.Error.Detail["kind"] != "not_authenticated" || len(r.f.Requests()) != 0 {
		t.Fatalf("%+v %d", e.Error, len(r.f.Requests()))
	}
}

func TestUnknownOpAndNoTokenOnAnyOp(t *testing.T) {
	r := newRig(t)
	r.run("login", "").fail(t, wizerr.Usage)
	r.run("", "").fail(t, wizerr.Usage)
	r.run("gql\x1b[31m", "").fail(t, wizerr.Usage)
	r.f.Handle(func(w http.ResponseWriter, q *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	canary := r.h.ReadCache(t)["access_token"].(string)
	for _, op := range []string{"gql", "api-url", "ensure-login", "version"} {
		res := r.run(op, gqlReq("{ a }", ""))
		if strings.Contains(res.stdout+res.stderr, canary) || strings.Contains(res.stdout+res.stderr, "refresh_token") {
			t.Fatalf("%s leaked a token", op)
		}
	}
}

// canary suite over the bridge streams
func TestCanaryTokensNeverReachTheBridgeStreams(t *testing.T) {
	r := newRig(t)
	r.deadline = 500 * time.Millisecond // the network-failure scenario would otherwise retry with real backoff
	canaryAT := testutil.JWT("CANARY-ACCESS-TOKEN-AAAA", time.Now().Add(time.Hour), nil)
	canaryRT := "CANARY-REFRESH-TOKEN-BBBB"
	handlers := []http.HandlerFunc{
		func(w http.ResponseWriter, q *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) },
		func(w http.ResponseWriter, q *http.Request) {
			testutil.JSON(w, 400, map[string]any{"errors": []any{"x"}})
		},
		func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(401) },
		func(w http.ResponseWriter, q *http.Request) { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close() },
		func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(403)
		},
	}
	var all strings.Builder
	for _, h := range handlers {
		r.f.Reset()
		r.f.Handle(h)
		r.h.WriteCache(t, map[string]any{"access_token": canaryAT, "refresh_token": canaryRT, "client_id": "cid", "api_url": api})
		for _, op := range []string{"gql", "api-url", "ensure-login", "version"} {
			res := r.run(op, `{"protocol":1,"query":"{ a }"}`)
			all.WriteString(res.stdout + res.stderr)
		}
	}
	// trailing CR/LF token
	r.h.WriteCache(t, map[string]any{"access_token": canaryAT + "\r\n", "refresh_token": canaryRT, "client_id": "cid", "api_url": api})
	res := r.run("gql", gqlReq("{ a }", ""))
	all.WriteString(res.stdout + res.stderr)
	if strings.Contains(all.String(), "CANARY") {
		t.Fatalf("a canary reached a bridge stream:\n%s", all.String())
	}
}

func TestFailWritesOneSanitizedLineAndAnASCIIEnvelopeWhatevertheError(t *testing.T) {
	var out, errb bytes.Buffer
	h := &Handler{Stdout: &out, Stderr: &errb}
	st := h.Fail(wizerr.New(wizerr.HTTPError, "bad \x1b[31mthing\nforged: line é").WithDetail("body", "multi\nline").WithDetail("status", 400))
	if st != 6 || strings.Count(errb.String(), "\n") != 1 || strings.ContainsAny(errb.String(), "\x1b") {
		t.Fatalf("%d %q", st, errb.String())
	}
	var e envelope
	if err := json.Unmarshal(out.Bytes(), &e); err != nil || e.Error.Detail["body"] != "multi\nline" {
		t.Fatalf("%v %q", err, out.String())
	}
	for _, c := range out.Bytes()[:out.Len()-1] {
		if c < 0x20 || c >= 0x7f {
			t.Fatalf("raw byte %#x in the envelope", c)
		}
	}
	out.Reset()
	errb.Reset()
	if st := h.Fail(os.ErrClosed); st != 70 || !strings.Contains(errb.String(), "INTERNAL") {
		t.Fatalf("a non-wiz error must be INTERNAL: %d %q", st, errb.String())
	}
}
