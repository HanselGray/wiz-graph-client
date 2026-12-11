// SPDX-License-Identifier: Apache-2.0

// Package testutil is test support code: a fake Wiz API and IdP on loopback, and a CONNECT proxy that routes the
// allowlisted Wiz host names to it.  It is imported only from _test.go files; a test (internal/repocheck) asserts that
// it is not part of the wiz-graph-client binary.
//
// How a test reaches the fake without any test hook in the production code: the binary takes its proxy and extra CA from
// config.json in the state directory ("proxy_url", "ca_file"), exactly as a user behind a corporate gateway would configure
// them (the environment is cleared, so a test never inherits a proxy).  NewHome writes that file: the fake CA is a file named by ca_file, and
// proxy_url points at the CONNECT proxy, which tunnels every
// requested host (api.us17.app.wiz.io, auth.app.wiz.io, and so on) to the fake TLS server.  So the real allowlist
// check, the real TLS verification and the real transport run in every test; only the destination socket is the
// fake.  The proxy refuses to dial anything that is not loopback, so a stray live call fails the suite.
package testutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Recorded is one request seen by the fake server.
type Recorded struct {
	Host       string // the Host header (what the client asked for)
	ServerName string // the TLS SNI
	Method     string
	Path       string
	Header     http.Header
	Body       []byte
}

// Fake is the fake Wiz and IdP.
type Fake struct {
	mu       sync.Mutex
	handler  http.HandlerFunc
	reqs     []Recorded
	connects []string

	tlsLn   net.Listener
	proxyLn net.Listener
	otherLn net.Listener
	dir     string
	caFile  string
	closeFn []func()
}

// ProxyURL is the URL for "proxy_url" in config.json.
func (f *Fake) ProxyURL() string { return "http://" + f.proxyLn.Addr().String() }

// CAFile is the PEM file of the fake CA (for "ca_file" in config.json).
func (f *Fake) CAFile() string { return f.caFile }

// ConfigJSON is a config.json that routes a process through the fake.
func (f *Fake) ConfigJSON() []byte {
	b, _ := json.Marshal(map[string]any{"version": 1, "proxy_url": f.ProxyURL(), "ca_file": f.caFile})
	return append(b, '\n')
}

// netEnv are the variables the binary honours by default; a test must not inherit them from the developer's shell.
var netEnv = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "NO_PROXY", "no_proxy"}

// ClearEnv removes the proxy and CA variables from the process (use from TestMain, before the first request).
func ClearEnv() {
	for _, k := range netEnv {
		_ = os.Unsetenv(k)
	}
}

// Handle sets the handler for the next requests.
func (f *Fake) Handle(h http.HandlerFunc) {
	f.mu.Lock()
	f.handler = h
	f.mu.Unlock()
}

// Reset clears the recorded requests and the handler.
func (f *Fake) Reset() {
	f.mu.Lock()
	f.handler, f.reqs, f.connects = nil, nil, nil
	f.mu.Unlock()
}

// Requests returns a copy of the recorded requests.
func (f *Fake) Requests() []Recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Recorded(nil), f.reqs...)
}

// Connects returns the hosts the proxy was asked to tunnel to, in order.
func (f *Fake) Connects() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.connects...)
}

// Close stops everything.
func (f *Fake) Close() {
	for _, fn := range f.closeFn {
		fn()
	}
	_ = os.RemoveAll(f.dir)
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	sn := ""
	if r.TLS != nil {
		sn = r.TLS.ServerName
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, Recorded{Host: r.Host, ServerName: sn, Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
	h := f.handler
	f.mu.Unlock()
	if h == nil {
		http.Error(w, "no handler", http.StatusInternalServerError)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	h(w, r)
}

func newCA(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wiz-graph-client test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func leaf(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func dynamicCert(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	cache := map[string]*tls.Certificate{}
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := h.ServerName
		if name == "" {
			name = "localhost"
		}
		mu.Lock()
		defer mu.Unlock()
		if c, ok := cache[name]; ok {
			return c, nil
		}
		c := leaf(t, ca, caKey, []string{name})
		cache[name] = &c
		return &c, nil
	}
}

// Start builds the fake.  It works with testing.M (TestMain) and *testing.T: pass a testing.TB-compatible value.
func Start(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{}
	dir, err := os.MkdirTemp("", "wiz-fake-")
	if err != nil {
		t.Fatal(err)
	}
	f.dir = dir
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	ca, caKey, caPEM := newCA(t)
	f.caFile = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(f.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	// a certificate is minted for whatever name the client asks for (SNI), signed by the fake CA
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: dynamicCert(t, ca, caKey), MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	f.tlsLn = ln
	srv := &http.Server{Handler: http.HandlerFunc(f.serve), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(ln) }()
	f.closeFn = append(f.closeFn, func() { _ = srv.Close() })

	// a second server whose certificate comes from a CA that nobody trusts, for "untrusted.app.wiz.io"
	ca2, ca2Key, _ := newCA(t)
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: dynamicCert(t, ca2, ca2Key), MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	f.otherLn = ln2
	srv2 := &http.Server{Handler: http.HandlerFunc(f.serve), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv2.Serve(ln2) }()
	f.closeFn = append(f.closeFn, func() { _ = srv2.Close() })

	pln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.proxyLn = pln
	psrv := &http.Server{Handler: http.HandlerFunc(f.connect), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = psrv.Serve(pln) }()
	f.closeFn = append(f.closeFn, func() { _ = psrv.Close() })
	return f
}

// connect is the CONNECT proxy.  It tunnels to the fake TLS server; it never dials anything else.
func (f *Fake) connect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	f.mu.Lock()
	f.connects = append(f.connects, r.Host)
	f.mu.Unlock()
	target := f.tlsLn.Addr().String()
	if strings.HasPrefix(r.Host, "untrusted.app.wiz.io") || strings.HasPrefix(r.Host, "api.untrusted.app.wiz.io") {
		target = f.otherLn.Addr().String()
	}
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		http.Error(w, "dial", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { _, _ = io.Copy(up, conn); _ = up.Close() }()
	go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
}

// ---------------------------------------------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------------------------------------------

// JSON writes a JSON response.
func JSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// Main runs a package's tests with a fake started and the proxy and CA variables cleared, and returns the exit code.  NewHome points
// each test's config.json at the fake.  Use as
// `func TestMain(m *testing.M) { os.Exit(testutil.Main(m)) }`.
func Main(m *testing.M) int {
	f := Start(testing.TB(nopTB{}))
	Default = f
	ClearEnv()
	code := m.Run()
	f.Close()
	return code
}

// Default is the fake started by Main.
var Default *Fake

// nopTB lets Start run before a *testing.T exists; failures panic.
type nopTB struct{ testing.TB }

func (nopTB) Helper()                           {}
func (nopTB) Fatal(args ...any)                 { panic(args) }
func (nopTB) Fatalf(format string, args ...any) { panic(format) }
