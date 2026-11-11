// Package netio is the only package that touches the network.  Every request in the program,
// including the device-code and refresh calls, goes through PostJSON or PostForm:
//
//   - the URL must be one of the two constant auth endpoints or pass config.ValidateAPIURL, re-checked here at the sink
//     whatever the caller did before;
//   - the method is POST and the content type is application/json or application/x-www-form-urlencoded: no caller can
//     choose a method or add a header;
//   - the http.Client is this package's own, never http.DefaultClient or DefaultTransport; its CheckRedirect returns
//     http.ErrUseLastResponse, so a 3xx is a typed error and no follow-up request exists;
//   - net/http never reads ~/.netrc; TLS verification is on, minimum TLS 1.2, system trust store;
//   - the proxy is http.ProxyFromEnvironment, which keeps the corporate-gateway posture of the Python client (the review F11,
//     accepted): HTTPS_PROXY / NO_PROXY are honoured, and SSL_CERT_FILE / SSL_CERT_DIR replace the trust store;
//   - the response body is read with a hard size cap before it is held in memory;
//   - the Authorization header is set on each request's own header map and is not stored anywhere.
package netio

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-ql-client/internal/version"
)

// Result is a minimal response snapshot.  Its String form shows the status only, never headers or a body.
type Result struct {
	Status int
	Header http.Header
	Body   []byte
}

// String implements fmt.Stringer; %v and %+v of a Result print the status only.
func (r *Result) String() string { return "<netio.Result " + strconv.Itoa(r.Status) + ">" }

// GoString implements fmt.GoStringer for %#v.
func (r *Result) GoString() string { return r.String() }

// NetworkError is a transport-level failure reduced to a class name: it never carries the text of the underlying
// error, which can echo a URL, a header or a body.
type NetworkError struct {
	Class     string
	Retryable bool
}

func (e *NetworkError) Error() string { return "network error: " + e.Class }

var authURLs = map[string]struct{}{config.DeviceURL: {}, config.RefreshURL: {}}

// CheckDestination is the credential sink check.  The auth endpoints are constants; everything else must be an
// allowlisted API URL in its normalized form.
func CheckDestination(u string) error {
	if _, ok := authURLs[u]; ok {
		return nil
	}
	normalized, err := config.ValidateAPIURL(u, false)
	if err != nil {
		return err
	}
	if normalized != u {
		// the caller must pass the normalized form; sending a differently spelled URL is refused
		return wizerr.New(wizerr.ConfigInvalid, "destination is not in normalized form: "+sanitize.String(u, 120))
	}
	return nil
}

var (
	clientOnce sync.Once
	client     *http.Client
)

func newClient() *http.Client {
	tr := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    30 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 * 1024,
	}
	return &http.Client{
		Transport: tr,
		// never follow a redirect.  The 3xx response itself is returned and turned into a typed error.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func getClient() *http.Client {
	clientOnce.Do(func() { client = newClient() })
	return client
}

// PostJSON POSTs body (already gated and serialized by the caller) to url with Content-Type application/json.
// bearer is sent as the Authorization header; it is validated against the access-token character set here too.
// Network failures return *NetworkError; a 3xx is REDIRECT_BLOCKED; an oversize response is LIMIT_EXCEEDED.
func PostJSON(ctx context.Context, rawURL, bearer string, body []byte, timeout time.Duration, maxBytes int64) (*Result, error) {
	if err := CheckDestination(rawURL); err != nil {
		return nil, err
	}
	if _, isAuth := authURLs[rawURL]; isAuth {
		return nil, wizerr.New(wizerr.Internal, "a JSON body is never posted to an auth endpoint")
	}
	if err := config.CheckToken(bearer, config.AccessToken); err != nil {
		return nil, err
	}
	return do(ctx, rawURL, "application/json", "Bearer "+bearer, bytes.NewReader(body), timeout, maxBytes)
}

// PostForm POSTs form values to one of the two constant auth endpoints.  A nil values sends an empty body and no
// content type (the first device-code call).
func PostForm(ctx context.Context, rawURL string, values url.Values, timeout time.Duration, maxBytes int64) (*Result, error) {
	if _, ok := authURLs[rawURL]; !ok {
		return nil, wizerr.New(wizerr.Internal, "a form is posted only to an auth endpoint")
	}
	if values == nil {
		return do(ctx, rawURL, "", "", http.NoBody, timeout, maxBytes)
	}
	return do(ctx, rawURL, "application/x-www-form-urlencoded", "", strings.NewReader(values.Encode()), timeout, maxBytes)
}

func do(ctx context.Context, rawURL, contentType, authorization string, body io.Reader, timeout time.Duration, maxBytes int64) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, body)
	if err != nil {
		return nil, &NetworkError{Class: "InvalidURL"}
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	req.Header.Set("User-Agent", "wiz-graph-client/"+version.Version)
	resp, err := getClient().Do(req)
	if err != nil {
		return nil, classify(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		u, _ := url.Parse(rawURL)
		host := ""
		if u != nil {
			host = u.Host
		}
		return nil, wizerr.New(wizerr.RedirectBlocked, "HTTP "+strconv.Itoa(resp.StatusCode)+" redirect from "+
			sanitize.String(host, 80)+" refused; no redirect is ever followed").WithDetail("status", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, wizerr.New(wizerr.LimitExceeded, "response larger than "+strconv.FormatInt(maxBytes, 10)+" bytes")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, classify(ctx, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, wizerr.New(wizerr.LimitExceeded, "response larger than "+strconv.FormatInt(maxBytes, 10)+" bytes")
	}
	return &Result{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: data}, nil
}

// classify reduces any client error to a class name.  An invalid Content-Length cannot be fixed by a retry and is
// a typed error.
func classify(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &NetworkError{Class: "Timeout", Retryable: true}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return wizerr.New(wizerr.Deadline, "cancelled")
	}
	msg := err.Error()
	if strings.Contains(msg, "Content-Length") || strings.Contains(msg, "content-length") {
		return wizerr.New(wizerr.HTTPError, "response has an invalid Content-Length header").WithDetail("kind", "response")
	}
	var uerr x509.UnknownAuthorityError
	var cerr x509.CertificateInvalidError
	var herr x509.HostnameError
	var ne net.Error
	switch {
	case errors.As(err, &uerr), errors.As(err, &cerr), errors.As(err, &herr):
		return &NetworkError{Class: "SSLError", Retryable: true}
	case errors.As(err, &ne) && ne.Timeout():
		return &NetworkError{Class: "Timeout", Retryable: true}
	case errors.As(err, &ne):
		return &NetworkError{Class: "ConnectionError", Retryable: true}
	}
	return &NetworkError{Class: "RequestError", Retryable: true}
}

// ---------------------------------------------------------------------------------------------------------------
// Gateway-block detection: carried over from wrapper._is_gateway_block / _gateway_msg unchanged.
// ---------------------------------------------------------------------------------------------------------------

// IsGatewayBlock is true when a 401, 403 or 407 comes from the corporate web proxy, not from Wiz.  Wiz answers auth
// errors with JSON; the gateways seen here (proxy 2026-09-28 NTLM 401, proxy v7.6 403) answer with an HTML page
// and/or an NTLM or Basic challenge.  Retrying or refreshing the Wiz token cannot fix these, so callers fail fast.
func IsGatewayBlock(r *Result) bool {
	if r.Status != 401 && r.Status != 403 && r.Status != 407 {
		return false
	}
	// auth.app.wiz.io answers an expired refresh token with a bare text/plain "Unauthorized" plus its own
	// wiz-session-id cookie (seen 2026-10-25): that is Wiz, not the gateway.
	if strings.Contains(strings.Join(r.Header.Values("Set-Cookie"), ", "), "wiz-session-id") {
		return false
	}
	ct := r.Header.Get("Content-Type")
	wa := r.Header.Get("WWW-Authenticate")
	return !strings.Contains(ct, "json") || strings.Contains(wa, "NTLM") || strings.Contains(wa, "Web Gateway")
}

// GatewayMessage is the old one-line message, with the host and the Via header sanitized.
func GatewayMessage(r *Result, rawURL string) string {
	host := "?"
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			host = u.Host
		}
	}
	host = sanitize.String(host, 80)
	via := sanitize.String(viaOf(r), 200)
	return "HTTP " + strconv.Itoa(r.Status) + " from the network web gateway for " + host + ", not from Wiz (Via: " + via +
		"). Log in to / get " + host + " allowed on the gateway, then re-run (or --resume)."
}

// GatewayError builds the typed GATEWAY_BLOCK error.  where is "graphql", "refresh" or "login".
func GatewayError(r *Result, rawURL, where string) *wizerr.Error {
	return wizerr.New(wizerr.GatewayBlock, GatewayMessage(r, rawURL)).
		WithDetail("where", where).WithDetail("via", sanitize.String(viaOf(r), 200)).WithDetail("status", r.Status)
}

func viaOf(r *Result) string {
	if vs := r.Header.Values("Via"); len(vs) > 0 {
		return vs[0]
	}
	return "?"
}
