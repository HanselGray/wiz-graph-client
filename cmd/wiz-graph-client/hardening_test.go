// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

// With "strict_network": true the proxy and the extra CA come from config.json only.  Whoever can set HTTPS_PROXY and SSL_CERT_FILE
// for one run could name a TLS-terminating proxy of their own and read the bearer token, so the binary refuses those variables unless
// config.json repeats them.
func TestStrictNetworkRefusesProxyAndCAFromTheEnvironmentUnlessConfigJSONPinsThem(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("ENV", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	cfg := filepath.Join(e.h.Dir, "config.json")
	var m map[string]any
	if b, err := os.ReadFile(cfg); err != nil || json.Unmarshal(b, &m) != nil {
		t.Fatal(err)
	}
	m["strict_network"] = true
	pinned, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	proxy, ca := "HTTPS_PROXY="+e.f.ProxyURL(), "SSL_CERT_FILE="+e.f.CAFile()
	if err := os.WriteFile(cfg, []byte(`{"version":1,"strict_network":true}`), 0o600); err != nil { // strict, nothing pinned
		t.Fatal(err)
	}
	for _, extra := range [][]string{{proxy}, {ca}, {proxy, ca}, {"https_proxy=" + e.f.ProxyURL()}, {"SSL_CERT_DIR=" + e.h.Dir}} {
		for _, args := range [][]string{{"version"}, {"query", "-f", "-"}, {"bridge", "version"}} {
			r := wiz(t, extra, "{ projects { totalCount } }", args...)
			if r.code != wizerr.ExitStatus(wizerr.ConfigInvalid) || !strings.Contains(r.stderr, "CONFIG_INVALID") {
				t.Errorf("%v %v: %+v", extra, args, r)
			}
			if strings.Contains(r.stderr, e.f.ProxyURL()) || strings.Contains(r.stderr, e.f.CAFile()) {
				t.Errorf("%v %v: the refusal echoes the value: %q", extra, args, r.stderr)
			}
			if args[0] != "bridge" && r.stdout != "" {
				t.Errorf("%v %v: stdout must stay empty: %q", extra, args, r.stdout)
			}
		}
	}
	if n := len(e.f.Connects()) + len(e.f.Requests()); n != 0 {
		t.Fatalf("a refused start still reached the proxy %d times", n)
	}
	// the same values, pinned in config.json by the user, work
	if err := os.WriteFile(cfg, pinned, 0o600); err != nil {
		t.Fatal(err)
	}
	r := wiz(t, []string{proxy, ca}, "{ projects { totalCount } }", "query", "-f", "-")
	if r.code != 0 || !strings.Contains(r.stdout, "totalCount") {
		t.Fatalf("pinned values must work: %+v", r)
	}
	// a different proxy in the environment is still refused when another one is pinned
	r = wiz(t, []string{"HTTPS_PROXY=http://attacker.example:8080"}, "", "version")
	if r.code != wizerr.ExitStatus(wizerr.ConfigInvalid) {
		t.Fatalf("a proxy that differs from the pinned one: %+v", r)
	}
}

// Default mode behaves like a normal CLI.  A developer shell that exports SSL_CERT_FILE must start without a refusal or a warning.
func TestDefaultNetworkModeStartsWithTheSystemCAVariable(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("ENV", "https://api.us17.app.wiz.io/graphql"))
	if err := os.WriteFile(filepath.Join(e.h.Dir, "config.json"), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := wiz(t, []string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"}, "", "version")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("a system CA bundle in SSL_CERT_FILE must start quietly: %+v", r)
	}
}

// Without strict_network, a proxy and a CA bundle from the environment are used, as in any Go program.
func TestDefaultNetworkModeUsesTheEnvironmentProxyAndCA(t *testing.T) {
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("ENV", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	if err := os.WriteFile(filepath.Join(e.h.Dir, "config.json"), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := wiz(t, []string{"HTTPS_PROXY=" + e.f.ProxyURL(), "SSL_CERT_FILE=" + e.f.CAFile()}, "{ projects { totalCount } }", "query", "-f", "-")
	if r.code != 0 || !strings.Contains(r.stdout, "totalCount") || r.stderr != "" {
		t.Fatalf("%+v", r)
	}
	if len(e.f.Connects()) == 0 {
		t.Fatal("the request did not go through the proxy named in HTTPS_PROXY")
	}
}

// A hard link in the workspace to the token cache is the same file under another name.  It must not be read as a variables file,
// where a server that echoes an uncoercible value would hand the refresh token back to the caller.
func TestAHardLinkToTheTokenCacheIsNotReadAsAVariablesFile(t *testing.T) {
	clean(t)
	e := setup(t)
	const refresh = "REFRESHSECRET0123456789"
	e.h.WriteCache(t, map[string]any{"access_token": testutil.FreshJWT("HL"), "refresh_token": refresh, "client_id": "client-id-0123456789",
		"api_url": "https://api.us17.app.wiz.io/graphql"})
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	if st, _, errs := do(t, "", "init", "--workspace", ws); st != 0 {
		t.Fatalf("init: %d %q", st, errs)
	}
	link := filepath.Join(ws, "reports", "v.json")
	if err := os.Link(e.h.Cache, link); err != nil {
		t.Skip("hard links are not possible here:", err)
	}
	q := filepath.Join(ws, "reports", "q.graphql")
	if err := os.WriteFile(q, []byte(`query($refresh_token: Int){ projects { totalCount } }`), 0o600); err != nil {
		t.Fatal(err)
	}
	// a server that quotes a value it cannot coerce, as graphql-js does
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct{ Variables map[string]string }
		_ = json.Unmarshal(b, &req)
		testutil.JSON(w, 200, map[string]any{"errors": []any{map[string]any{"message": `Variable "$refresh_token" got invalid value "` + req.Variables["refresh_token"] + `"`}}})
	})
	for _, args := range [][]string{{"query", "-f", q, "--vars", link}, {"query", "-f", link}} {
		st, out, errs := do(t, "", args...)
		if st != wizerr.ExitStatus(wizerr.LocalFSRefused) || !strings.Contains(errs, "LOCAL_FS_REFUSED") {
			t.Errorf("%v: %d %q %q", args, st, out, errs)
		}
		if strings.Contains(out+errs, refresh) {
			t.Errorf("%v: the refresh token reached the output", args)
		}
	}
	if n := len(e.f.Requests()); n != 0 {
		t.Fatalf("a refused input file still produced %d requests", n)
	}
}

// A peer that reflects the Authorization header into an error body must not make the program print the bearer token, on stderr or
// in the bridge envelope.
func TestAReflectedBearerTokenIsRedactedEverywhere(t *testing.T) {
	clean(t)
	e := setup(t)
	tok := testutil.FreshJWT("REFLECT")
	e.h.WriteCache(t, map[string]any{"access_token": tok, "refresh_token": "RT", "client_id": "c", "api_url": "https://api.us17.app.wiz.io/graphql"})
	reflect := func(status int) {
		e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
			testutil.JSON(w, status, map[string]any{"errors": []any{map[string]any{"message": "bad request, headers: " + r.Header.Get("Authorization")}}})
		})
	}
	for _, status := range []int{400, 200} { // an HTTP error body, and a GraphQL errors array in a 200
		reflect(status)
		st, out, errs := do(t, "{ a }", "query", "-f", "-")
		if st == 0 || strings.Contains(out+errs, tok) || strings.Contains(out+errs, tok[:20]) || !strings.Contains(errs, "[redacted]") {
			t.Errorf("HTTP %d, query: %d %q %q", status, st, out, errs)
		}
		_, bout, berr := do(t, `{"protocol":1,"query":"{ a }"}`, "bridge", "gql")
		if strings.Contains(bout+berr, tok) || strings.Contains(bout+berr, tok[:20]) || !strings.Contains(bout, "[redacted]") {
			t.Errorf("HTTP %d, bridge: %q %q", status, bout, berr)
		}
	}
	// a token in the gateway's non-JSON page is covered too
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(400)
		_, _ = io.WriteString(w, "echo "+r.Header.Get("Authorization"))
	})
	if _, out, errs := do(t, "{ a }", "query", "-f", "-"); strings.Contains(out+errs, tok[:20]) {
		t.Errorf("plain-text body: %q %q", out, errs)
	}
}

// The response limit is 64 MiB, but the output is escaped to ASCII and a two-byte character becomes six bytes.  query must apply the
// same escaped-size limit as the bridge instead of printing a page three times the cap.
func TestQueryRefusesAResponseThatIsTooLargeOnceEscaped(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("BIG", "https://api.us17.app.wiz.io/graphql"))
	serve := func(text string) {
		e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":{"a":"`+text+`"}}`)
		})
	}
	serve(strings.Repeat("\u00e9", 12<<20)) // 24 MiB on the wire, 72 MiB escaped
	for _, args := range [][]string{{"query", "-f", "-"}, {"query", "-f", "-", "--compact"}} {
		st, out, errs := do(t, "{ a }", args...)
		if st != wizerr.ExitStatus(wizerr.LimitExceeded) || out != "" || !strings.Contains(errs, "once escaped") {
			t.Errorf("%v: %d %d bytes out, %q", args, st, len(out), errs)
		}
	}
	serve(strings.Repeat("\u00e9", 1<<20)) // 6 MiB escaped: well inside the limit
	if st, out, errs := do(t, "{ a }", "query", "-f", "-", "--compact"); st != 0 || errs != "" || len(out) != len(`{"a":""}`)+6<<20+1 {
		t.Errorf("under the limit: %d %d bytes out, %q", st, len(out), errs)
	}
}

// Indenting adds two spaces per level of nesting to every line.  A response just under the 64 MiB input limit that nests arrays 9000 deep
// and holds millions of elements would indent to hundreds of gigabytes; query refuses it instead, and --compact is not affected.
func TestQueryRefusesAnIndentedOutputThatWouldBeHuge(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("DEEP", "https://api.us17.app.wiz.io/graphql"))
	const depth = 9000
	elements := (60<<20 - 2*depth) / 2 // a body of about 60 MiB
	body := `{"data":` + strings.Repeat("[", depth) + strings.Repeat("0,", elements) + "0" + strings.Repeat("]", depth) + `}`
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	})
	st, out, errs := do(t, "{ a }", "query", "-f", "-")
	if st != wizerr.ExitStatus(wizerr.LimitExceeded) || out != "" || !strings.Contains(errs, "once indented") || !strings.Contains(errs, "--compact") {
		t.Errorf("indented: %d, %d bytes out, %q", st, len(out), errs)
	}
	if st, out, errs := do(t, "{ a }", "query", "-f", "-", "--compact"); st != 0 || errs != "" || len(out) != len(body)-len(`{"data":`)-1+1 {
		t.Errorf("compact: %d, %d bytes out, %q", st, len(out), errs)
	}
}

// JSON allows CR and LF between tokens and the server chooses where.  The bridge envelope must still be exactly one line.
func TestTheBridgeEnvelopeIsOneLineWhateverWhitespaceTheServerSends(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("WS", "https://api.us17.app.wiz.io/graphql"))
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{\"data\":\n{\"a\":\r\n1,\t\"b\": [\n2 ]}}")
	})
	st, out, errs := do(t, `{"protocol":1,"query":"{ a }"}`, "bridge", "gql")
	if st != 0 || errs != "" {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") || strings.ContainsAny(strings.TrimSuffix(out, "\n"), "\r\n\t") {
		t.Fatalf("the envelope is not one line: %q", out)
	}
	var env struct {
		OK   bool
		Data map[string]any
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data["a"] != float64(1) {
		t.Fatalf("%v %q", err, out)
	}
}

// failingWriter is a stdout that cannot take data: a full disk, or a closed target.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// A write that fails must end the command with a status that says so, not with 0 and a truncated file.
func TestAFailedOutputWriteIsAnErrorNotSuccess(t *testing.T) {
	clean(t)
	w := &presetWiz{total: 3}
	e := w.install(t)
	_ = e
	for _, args := range [][]string{
		{"projects", "--format", "json"}, {"projects", "--format", "jsonl"}, {"projects", "--format", "tsv"}, {"projects", "--count"},
		{"projects", "--check"}, {"query", "--check", "-f", "-"},
	} {
		var errb bytes.Buffer
		st := run(args, strings.NewReader("{ projects { totalCount } }"), failingWriter{}, &errb)
		if st != wizerr.ExitStatus(wizerr.LocalFSRefused) || !strings.Contains(errb.String(), "cannot write the output") {
			t.Errorf("%v: status %d, stderr %q", args, st, errb.String())
		}
	}
	// the query command, too
	e.h.WriteCache(t, testutil.GoodCache("W", "https://api.us17.app.wiz.io/graphql"))
	apiOK(e.f)
	var errb bytes.Buffer
	if st := run([]string{"query", "-f", "-"}, strings.NewReader("{ projects { totalCount } }"), failingWriter{}, &errb); st != wizerr.ExitStatus(wizerr.LocalFSRefused) {
		t.Errorf("query: status %d, stderr %q", st, errb.String())
	}
}

// --check says the gate accepts the query.  It must apply the variable limits of the send path, or it says yes to a request that is
// then refused.
func TestCheckAppliesTheVariableLimitsOfTheSendPath(t *testing.T) {
	clean(t)
	setup(t)
	huge := strings.Repeat("\u4e2d", 200_000) // 600 KB of text, 1.2 MB once escaped
	st, out, errs := do(t, "", "projects", "--check", "--search", huge)
	if st != wizerr.ExitStatus(wizerr.LimitExceeded) || out != "" {
		t.Fatalf("--check accepted variables that the send path refuses: %d %d bytes out, %q", st, len(out), errs)
	}
	if st, out, errs := do(t, "", "projects", "--check", "--search", "acme"); st != 0 || !strings.Contains(out, `"search"`) || errs != "" {
		t.Fatalf("%d %q %q", st, out, errs)
	}
}
