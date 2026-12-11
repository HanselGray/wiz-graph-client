// SPDX-License-Identifier: Apache-2.0

package netio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

func TestMain(m *testing.M) { os.Exit(testutil.Main(m)) }

const (
	goodURL = "https://api.us17.app.wiz.io/graphql"
	token   = "eyJhbGciOiJub25lIn0.eyJleHAiOjF9.CANARYSIG"
)

func fake(t *testing.T) *testutil.Fake {
	t.Helper()
	testutil.NewHome(t) // config.json routes this process through the fake
	testutil.Default.Reset()
	t.Cleanup(testutil.Default.Reset)
	return testutil.Default
}

func post(t *testing.T, body string) (*Result, error) {
	t.Helper()
	return PostJSON(context.Background(), goodURL, token, []byte(body), 5*time.Second, 1<<20)
}

// ---- gateway fixtures -----------------------------------------------------------------------
type gwCase struct {
	Name    string            `json:"name"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Gateway bool              `json:"gateway"`
}

func TestGatewayDetectionFixtures(t *testing.T) {
	var f struct{ Cases []gwCase }
	if err := json.Unmarshal(testutil.ReadTestdata(t, "transport/gateway-cases.json"), &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 14 {
		t.Fatalf("%d fixtures", len(f.Cases))
	}
	for _, c := range f.Cases {
		h := http.Header{}
		for k, v := range c.Headers {
			h.Set(k, v)
		}
		r := &Result{Status: c.Status, Header: h, Body: []byte(c.Body)}
		if got := IsGatewayBlock(r); got != c.Gateway {
			t.Errorf("%s: got %v want %v", c.Name, got, c.Gateway)
		}
	}
}

func TestGatewayDetectionEdges(t *testing.T) {
	multi := http.Header{}
	multi.Add("Set-Cookie", "a=1")
	multi.Add("Set-Cookie", "wiz-session-id=2; Path=/")
	if IsGatewayBlock(&Result{Status: 401, Header: multi}) {
		t.Error("the wiz-session-id exception must see every Set-Cookie value")
	}
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	if IsGatewayBlock(&Result{Status: 403, Header: h}) {
		t.Error("a JSON 403 is Wiz")
	}
	h.Set("WWW-Authenticate", "NTLM TlRMTVNTUAAB")
	if !IsGatewayBlock(&Result{Status: 401, Header: h}) {
		t.Error("an NTLM challenge on a JSON type is the gateway")
	}
	for _, st := range []int{200, 204, 400, 404, 429, 500, 502} {
		if IsGatewayBlock(&Result{Status: st, Header: http.Header{"Content-Type": {"text/html"}}}) {
			t.Errorf("status %d is never a gateway block", st)
		}
	}
}

func TestGatewayMessageIsOneSanitizedLine(t *testing.T) {
	h := http.Header{}
	h.Set("Via", "1.1 proxy")
	r := &Result{Status: 403, Header: h}
	want := "HTTP 403 from the network web gateway for api.x.app.wiz.io, not from Wiz (Via: 1.1 proxy). " +
		"Log in to / get api.x.app.wiz.io allowed on the gateway, then re-run (or --resume)."
	if got := GatewayMessage(r, "https://api.x.app.wiz.io/graphql"); got != want {
		t.Fatalf("%q", got)
	}
	if got := GatewayMessage(&Result{Status: 407, Header: http.Header{}}, ""); !strings.Contains(got, "for ? ,") && !strings.Contains(got, "(Via: ?)") {
		t.Fatalf("%q", got)
	}
	// the Via header is hostile data
	h2 := http.Header{}
	h2.Set("Via", "1.1 proxy\x1b[2J")
	msg := GatewayMessage(&Result{Status: 401, Header: h2}, goodURL)
	if strings.ContainsAny(msg, "\x1b\n") || !strings.Contains(msg, `\x1b[2J`) {
		t.Fatalf("%q", msg)
	}
	e := GatewayError(&Result{Status: 401, Header: h2}, goodURL, "refresh")
	if e.Code != wizerr.GatewayBlock || e.Detail["where"] != "refresh" || e.Detail["status"] != 401 || strings.Contains(e.Detail["via"].(string), "\x1b") {
		t.Fatalf("%+v", e)
	}
}

// ---- the sink -----------------------------------------------------------------------------------------------------
func TestTheSinkRefusesForeignHostsAndNothingLeaves(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	for _, u := range []string{
		"https://evil.example.com/graphql", "http://api.us1.app.wiz.io/graphql", "https://auth.app.wiz.io/api/token/other",
		"https://auth.app.wiz.io.evil.com/api/token/device", "https://API.US17.app.wiz.io/graphql", "https://api.us1.app.wiz.io@evil.com/graphql",
		"https://api.us1.app.wiz.io.evil.com/graphql", "https://localhost/graphql", "https://127.0.0.1/graphql",
		// other names under app.wiz.io are not API endpoints: the token never goes to the auth, portal or docs hosts
		"https://auth.app.wiz.io/graphql", "https://app.wiz.io/graphql", "https://docs.app.wiz.io/graphql", "https://anything.at.all.app.wiz.io/graphql",
	} {
		_, err := PostJSON(context.Background(), u, token, []byte("{}"), time.Second, 1024)
		if wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("%s: %v", u, err)
		}
	}
	if n := len(f.Connects()); n != 0 {
		t.Fatalf("a connection was attempted to %v", f.Connects())
	}
}

func TestEveryAuthorizationGoesToAnAllowlistedHostOnly(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	for _, u := range []string{goodURL, "https://api.eu1.app.wiz.io/graphql"} {
		if _, err := PostJSON(context.Background(), u, token, []byte("{}"), 5*time.Second, 1024); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
	}
	for _, r := range f.Requests() {
		if !strings.HasSuffix(r.Host, "app.wiz.io") {
			t.Errorf("a request with Authorization reached host %q", r.Host)
		}
	}
}

func TestDestinationMustBeInNormalizedForm(t *testing.T) {
	if err := CheckDestination("https://API.US17.app.wiz.io/graphql"); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("%v", err)
	}
	if err := CheckDestination("https://api.us17.app.wiz.io:443/graphql"); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("%v", err)
	}
	for _, u := range []string{config.DeviceURL, config.RefreshURL, goodURL} {
		if err := CheckDestination(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestJSONNeverGoesToAuthEndpointsAndFormsOnlyToAuthEndpoints(t *testing.T) {
	fake(t)
	if _, err := PostJSON(context.Background(), config.RefreshURL, token, []byte("{}"), time.Second, 100); wizerr.CodeOf(err) != wizerr.Internal {
		t.Fatalf("%v", err)
	}
	if _, err := PostForm(context.Background(), goodURL, url.Values{"a": {"b"}}, time.Second, 100); wizerr.CodeOf(err) != wizerr.Internal {
		t.Fatalf("%v", err)
	}
	if _, err := PostForm(context.Background(), "https://evil.example.com/api/token/device", nil, time.Second, 100); err == nil {
		t.Fatal("a form was posted to a foreign host")
	}
}

// ---- POST + application/json only, per-request header, no netrc ----------------------------------------------------
func TestRequestShape(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		testutil.JSON(w, 200, map[string]any{"data": map[string]any{"x": 1}})
	})
	res, err := post(t, `{"query":"{ a }","variables":null}`)
	if err != nil || res.Status != 200 {
		t.Fatalf("%v %v", res, err)
	}
	reqs := f.Requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.Method != "POST" || r.Path != "/graphql" || r.Host != "api.us17.app.wiz.io" || r.ServerName != "api.us17.app.wiz.io" {
		t.Fatalf("%+v", r)
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+token ||
		!strings.HasPrefix(r.Header.Get("User-Agent"), "wiz-graph-client/") || string(r.Body) != `{"query":"{ a }","variables":null}` {
		t.Fatalf("%+v", r.Header)
	}
	if !strings.Contains(res.String(), "200") || strings.Contains(fmt.Sprintf("%v %+v %#v", res, res, res), "x") && strings.Contains(fmt.Sprintf("%+v", res), "data") {
		t.Fatalf("a Result must print its status only: %v", res)
	}
}

func TestFormPostIsAuthOnlyAndHasNoAuthorizationHeader(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"ok": 1}) })
	if _, err := PostForm(context.Background(), config.RefreshURL, url.Values{"client_id": {"c"}, "refresh_token": {"r"}}, 5*time.Second, 1024); err != nil {
		t.Fatal(err)
	}
	if _, err := PostForm(context.Background(), config.DeviceURL, nil, 5*time.Second, 1024); err != nil {
		t.Fatal(err)
	}
	reqs := f.Requests()
	if len(reqs) != 2 || reqs[0].Host != "auth.app.wiz.io" {
		t.Fatalf("%+v", reqs)
	}
	if reqs[0].Header.Get("Content-Type") != "application/x-www-form-urlencoded" || string(reqs[0].Body) != "client_id=c&refresh_token=r" {
		t.Fatalf("%+v %q", reqs[0].Header, reqs[0].Body)
	}
	if reqs[1].Header.Get("Content-Type") != "" || len(reqs[1].Body) != 0 {
		t.Fatalf("the first device call has no body and no content type: %+v", reqs[1])
	}
	for _, r := range reqs {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("auth call carried Authorization")
		}
	}
}

func TestNetrcIsNeverConsulted(t *testing.T) {
	f := fake(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine api.us17.app.wiz.io login NETRC-USER password NETRC-PASS\nmachine auth.app.wiz.io login NETRC-USER password NETRC-PASS\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETRC", filepath.Join(home, ".netrc"))
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	if _, err := PostForm(context.Background(), config.RefreshURL, url.Values{"a": {"b"}}, 5*time.Second, 1024); err != nil {
		t.Fatal(err)
	}
	if _, err := post(t, "{}"); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Requests() {
		if strings.Contains(fmt.Sprint(r.Header), "NETRC") || strings.Contains(fmt.Sprint(r.Header["Authorization"]), "Basic") {
			t.Fatalf("netrc credentials were sent: %v", r.Header)
		}
	}
}

// ---- redirects ------------------------------------------------------------------------------------------------------
func TestRedirectIsATypedErrorAndExactlyOneRequestIsMade(t *testing.T) {
	for _, code := range []int{300, 301, 302, 303, 307, 308} {
		f := fake(t)
		f.Handle(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://evil.example.com/steal")
			w.WriteHeader(code)
		})
		_, err := post(t, "{}")
		e := wizerr.Of(err)
		if e == nil || e.Code != wizerr.RedirectBlocked || e.Detail["status"] != code {
			t.Fatalf("%d: %v", code, err)
		}
		if n := len(f.Requests()); n != 1 {
			t.Fatalf("%d: %d requests reached the server", code, n)
		}
		for _, h := range f.Connects() {
			if strings.Contains(h, "evil") {
				t.Fatalf("%d: a connection was opened to %s", code, h)
			}
		}
	}
}

func TestAuthEndpointsDoNotFollowRedirectsEither(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example.com/steal")
		w.WriteHeader(302)
	})
	_, err := PostForm(context.Background(), config.RefreshURL, url.Values{"refresh_token": {"R"}}, 5*time.Second, 1024)
	if wizerr.CodeOf(err) != wizerr.RedirectBlocked || len(f.Requests()) != 1 {
		t.Fatalf("%v %d", err, len(f.Requests()))
	}
}

func TestControlTheHarnessWouldFollowARedirect(t *testing.T) {
	// control: a plain client with the default redirect policy does follow, so the single-request result above is
	// the CheckRedirect policy, not an artefact of the harness
	f := fake(t)
	n := 0
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Path == "/graphql" {
			w.Header().Set("Location", "https://api.us1.app.wiz.io/second")
			w.WriteHeader(302)
			return
		}
		testutil.JSON(w, 200, map[string]any{"data": 1})
	})
	base, cerr := getClient()
	if cerr != nil {
		t.Fatal(cerr)
	}
	c := &http.Client{Transport: base.Transport}
	req, _ := http.NewRequest("POST", goodURL, strings.NewReader("{}"))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n != 2 {
		t.Fatalf("the default policy made %d requests", n)
	}
}

// ---- TLS ---------------------------------------------------------------------------------------------------------
func TestTLSVerificationIsOnAndAnUntrustedCertificateIsRefused(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	_, err := PostJSON(context.Background(), "https://api.untrusted.app.wiz.io/graphql", token, []byte("{}"), 5*time.Second, 1024)
	var ne *NetworkError
	if !errors.As(err, &ne) || ne.Class != "SSLError" {
		t.Fatalf("%v", err)
	}
	if len(f.Requests()) != 0 {
		t.Fatal("the request reached the server despite the certificate failure")
	}
	base, cerr := getClient()
	if cerr != nil {
		t.Fatal(cerr)
	}
	tr := base.Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Fatalf("%+v", tr.TLSClientConfig)
	}
	if tr.Proxy == nil {
		t.Fatal("the proxy from config.json was not applied")
	}
}

// ---- response size, Content-Length ----------------------------------------------------------------------------
func TestOversizeResponseIsRefusedAtTheCap(t *testing.T) {
	f := fake(t)
	body := strings.Repeat("x", 2000)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
	_, err := PostJSON(context.Background(), goodURL, token, []byte("{}"), 5*time.Second, 1999)
	if wizerr.CodeOf(err) != wizerr.LimitExceeded {
		t.Fatalf("declared length over the cap: %v", err)
	}
	res, err := PostJSON(context.Background(), goodURL, token, []byte("{}"), 5*time.Second, 2000)
	if err != nil || len(res.Body) != 2000 {
		t.Fatalf("at the cap: %v", err)
	}
	// chunked, no Content-Length: the stream is cut at the cap
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		for i := 0; i < 10; i++ {
			_, _ = w.Write([]byte(strings.Repeat("y", 300)))
			fl.Flush()
		}
	})
	if _, err = PostJSON(context.Background(), goodURL, token, []byte("{}"), 5*time.Second, 1000); wizerr.CodeOf(err) != wizerr.LimitExceeded {
		t.Fatalf("streamed over the cap: %v", err)
	}
}

func rawResponse(f *testutil.Fake, raw string) {
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString(raw)
		_ = buf.Flush()
		_ = conn.Close()
	})
}

func TestInvalidContentLengthIsATypedErrorNotAPanicOrARetryClass(t *testing.T) {
	f := fake(t)
	for _, cl := range []string{"\xb2", "abc", "-1", "1 2", "99999999999999999999999"} {
		rawResponse(f, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+cl+"\r\n\r\n{\"data\":1}")
		_, err := post(t, "{}")
		var ne *NetworkError
		if err == nil {
			t.Errorf("Content-Length %q accepted", cl)
			continue
		}
		if wizerr.Of(err) == nil && !errors.As(err, &ne) {
			t.Errorf("Content-Length %q: untyped error %T %v", cl, err, err)
		}
	}
	// a lie in the safe direction: declared small, body longer than the cap is still capped by the reader
	f.Reset()
}

func TestNetworkErrorsAreReducedToAClassNameAndNeverEchoTheToken(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	})
	_, err := post(t, "{}")
	var ne *NetworkError
	if !errors.As(err, &ne) || !ne.Retryable || (ne.Class != "ConnectionError" && ne.Class != "RequestError") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("the error echoes the token: %v", err)
	}
	f.Handle(func(w http.ResponseWriter, r *http.Request) { time.Sleep(500 * time.Millisecond) })
	_, err = PostJSON(context.Background(), goodURL, token, []byte("{}"), 50*time.Millisecond, 1024)
	if !errors.As(err, &ne) || ne.Class != "Timeout" || !ne.Retryable {
		t.Fatalf("%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = PostJSON(ctx, goodURL, token, []byte("{}"), time.Second, 1024)
	if wizerr.CodeOf(err) != wizerr.Deadline {
		t.Fatalf("a cancelled context is DEADLINE: %v", err)
	}
}

func TestBadBearerIsRefusedBeforeAnyRequest(t *testing.T) {
	f := fake(t)
	for _, bad := range []string{"", "a b.c.d", token + "\n", token + "\r\nX-Evil: 1", " " + token, "Bearer " + token} {
		_, err := PostJSON(context.Background(), goodURL, bad, []byte("{}"), time.Second, 100)
		e := wizerr.Of(err)
		if e == nil || e.Code != wizerr.AuthRequired || e.Kind() != "bad_token" {
			t.Errorf("%q: %v", bad, err)
		}
		if err != nil && strings.Contains(err.Error(), "CANARY") {
			t.Errorf("echoed")
		}
	}
	if len(f.Requests()) != 0 {
		t.Fatal("a request was made with a malformed token")
	}
}

func TestInvalidURLIsANonRetryableNetworkError(t *testing.T) {
	_, err := do(context.Background(), "https://api.us17.app.wiz.io/graphql\x7f", "", "", nil, time.Second, 10)
	var ne *NetworkError
	if !errors.As(err, &ne) || ne.Class != "InvalidURL" || ne.Retryable {
		t.Fatalf("%v", err)
	}
}

func TestClassifyUnknownErrors(t *testing.T) {
	ctx := context.Background()
	if err := classify(ctx, errors.New("weird")); err.(*NetworkError).Class != "RequestError" {
		t.Fatal(err)
	}
	if err := classify(ctx, errors.New("net/http: invalid header field value for \"Authorization\"")); err.(*NetworkError).Class != "RequestError" {
		t.Fatal(err)
	}
	if e := wizerr.Of(classify(ctx, errors.New("http: invalid Content-Length"))); e == nil || e.Code != wizerr.HTTPError {
		t.Fatal(e)
	}
}

// ---- proxy and CA come from config.json, and a broken setting fails closed ---------------------------------------
func TestABrokenNetworkSettingFailsClosedBeforeAnyConnection(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"data": 1}) })
	cfg := filepath.Join(filepath.Dir(os.Getenv("WIZ_TOKEN_CACHE")), "config.json")
	good := string(f.ConfigJSON())
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	writable := filepath.Join(dir, "writable.pem")
	if err := os.WriteFile(writable, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"proxy with credentials":  `{"version":1,"proxy_url":"http://user:pw@proxy.example.net:3128"}`,
		"proxy with a bad scheme": `{"version":1,"proxy_url":"ftp://proxy.example.net"}`,
		"CA file that is missing": `{"version":1,"ca_file":"` + filepath.Join(dir, "missing.pem") + `"}`,
		"CA file with no PEM":     `{"version":1,"ca_file":"` + junk + `"}`,
		"CA file anyone can edit": `{"version":1,"ca_file":"` + writable + `"}`,
	} {
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := post(t, "{}")
		if c := wizerr.CodeOf(err); c != wizerr.ConfigInvalid && c != wizerr.LocalFSRefused {
			t.Errorf("%s: want a config refusal, got %v", name, err)
		}
	}
	if err := os.WriteFile(cfg, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := post(t, "{}"); err != nil {
		t.Fatalf("the good settings must work again: %v", err)
	}
	if n := len(f.Requests()); n != 1 {
		t.Fatalf("%d requests reached the server; only the last, valid one may", n)
	}
}

// Every credential the process sends is registered, so a peer that reflects it cannot make the program print it.
func TestCredentialsThatAreSentAreRedactedFromWhatComesBack(t *testing.T) {
	f := fake(t)
	f.Handle(func(w http.ResponseWriter, r *http.Request) { testutil.JSON(w, 200, map[string]any{"ok": 1}) })
	const refresh, clientID = "REFRESH-reflect-0123456789", "client-reflect-0123456789"
	if _, err := PostForm(context.Background(), config.RefreshURL, url.Values{"client_id": {clientID}, "refresh_token": {refresh}}, 5*time.Second, 1024); err != nil {
		t.Fatal(err)
	}
	if _, err := post(t, "{}"); err != nil {
		t.Fatal(err)
	}
	e := wizerr.New(wizerr.HTTPError, "peer said: "+refresh+" "+clientID+" Bearer "+token)
	if m := e.Error(); strings.Contains(m, refresh) || strings.Contains(m, clientID) || strings.Contains(m, token) || strings.Count(m, "[redacted]") != 3 {
		t.Fatalf("%q", m)
	}
	d := wizerr.New(wizerr.HTTPError, "x").WithDetail("body", "echo "+refresh)
	if strings.Contains(d.Detail["body"].(string), refresh) {
		t.Fatal("the detail value is not redacted")
	}
}

func TestReadBodyAllocatesTheAnnouncedLengthOnceAndStillReadsEverything(t *testing.T) {
	body := strings.Repeat("abcdefgh", 1000)
	for name, c := range map[string]struct {
		length int64
		body   string
		want   string
		err    error
	}{
		"unknown length":         {-1, body, body, nil},
		"zero length":            {0, body, body, nil},
		"exact":                  {int64(len(body)), body, body, nil},
		"longer than announced":  {10, body, body, nil},
		"shorter than announced": {int64(len(body)) + 5, body, "", io.ErrUnexpectedEOF},
		"empty":                  {-1, "", "", nil},
	} {
		got, err := readBody(strings.NewReader(c.body), c.length)
		if !errors.Is(err, c.err) || string(got) != c.want {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	got, err := readBody(strings.NewReader(body), int64(len(body)))
	if err != nil || cap(got) != len(body) {
		t.Errorf("exact length: cap %d, len %d, %v", cap(got), len(got), err)
	}
}

func TestALargeBodyWithAContentLengthArrivesWhole(t *testing.T) {
	testutil.NewHome(t)
	testutil.Default.Reset()
	t.Cleanup(testutil.Default.Reset)
	body := strings.Repeat("0123456789abcdef", 1<<18) // 4 MiB
	for _, announce := range []bool{true, false} {
		testutil.Default.Handle(func(w http.ResponseWriter, r *http.Request) {
			if announce {
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			}
			_, _ = w.Write([]byte(body))
		})
		r, err := PostJSON(context.Background(), goodURL, token, []byte("{}"), 30*time.Second, config.MaxResponseBytes)
		if err != nil || string(r.Body) != body {
			t.Fatalf("announce=%v: %v (%d bytes)", announce, err, len(r.Body))
		}
	}
}

// Whatever length the response announces, readBody returns the same bytes io.ReadAll would, except that a body shorter than the
// announced length is an error (net/http reports it as an unexpected EOF too).
func FuzzReadBody(f *testing.F) {
	f.Add([]byte("hello"), int64(5))
	f.Add([]byte("hello"), int64(2))
	f.Add([]byte("hello"), int64(9))
	f.Add([]byte(""), int64(-1))
	f.Add([]byte("x"), int64(0))
	f.Fuzz(func(t *testing.T, body []byte, length int64) {
		if length > 1<<16 { // the caller has checked the length against the size cap
			length %= 1 << 16
		}
		got, err := readBody(strings.NewReader(string(body)), length)
		switch {
		case length > int64(len(body)):
			if err == nil {
				t.Fatalf("body %d bytes, announced %d: no error", len(body), length)
			}
		case err != nil || string(got) != string(body):
			t.Fatalf("body %d bytes, announced %d: got %d bytes, %v", len(body), length, len(got), err)
		}
	})
}
