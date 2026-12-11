// SPDX-License-Identifier: Apache-2.0

// Package auth is device-code login, the token cache, refresh and api_url resolution.
//
// Behaviour: device flow, 15-minute access tokens refreshed when fewer than 60 s remain, api_url precedence
// (explicit argument, then WIZ_API_URL, then the cached api_url, then the JWT claim), and the flat ~/.wiz/tokens.json
// format.
//
// Also:
//   - refresh is serialized across goroutines (one in-process mutex per lock file) AND across processes (flock on a
//     sidecar lock file).  After taking the lock the cache is re-read and expiry re-checked, so a second waiter uses
//     the token the first one just obtained instead of burning the rotating refresh token.
//   - profiles (--profile / WIZ_PROFILE): same format in tokens-<name>.json.
//   - every api_url is validated at every resolution point and again when read from the cache; a failing value
//     is a hard error, never a fallback.
//   - every token is checked against its character set when loaded and when received.
//   - cache files are handled by securefs; tokens are never printed, logged or put in an error.
//
// Token handling rule: the access token is returned to the caller and written to the cache, nothing else.  It is not
// stored on Auth, not in an error message, not printed.
//
// Required permissions: read/write the token directory (~/.wiz or the directory of WIZ_TOKEN_CACHE); HTTPS to
// auth.app.wiz.io.
package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/netio"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/securefs"
)

var (
	threadLocks      = map[string]*sync.Mutex{}
	threadLocksGuard sync.Mutex
)

func threadLock(key string) *sync.Mutex {
	threadLocksGuard.Lock()
	defer threadLocksGuard.Unlock()
	m := threadLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		threadLocks[key] = m
	}
	return m
}

// ---------------------------------------------------------------------------------------------------------------
// JWT helpers: an unverified decode, used only for expiry and for deriving a host that is then validated.
// ---------------------------------------------------------------------------------------------------------------

func jwtClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return map[string]any{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return map[string]any{}
	}
	return claims
}

// JWTExp returns the JWT exp claim (epoch seconds).  A non-numeric exp counts as missing.
func JWTExp(token string) (float64, bool) {
	n, ok := jwtClaims(token)["exp"].(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// JWTAPIURL derives the GraphQL endpoint from token claims.  It returns a VALIDATED URL or "".  A claim that looks like
// an API host but fails the host allowlist is a hard error, as is a dc claim that produces an invalid host: a failing
// value is never skipped in favour of another claim.
func JWTAPIURL(token string) (string, error) {
	claims := jwtClaims(token)
	keys := make([]string, 0, len(claims))
	for k := range claims {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic: Go map order is random
	for _, k := range keys {
		v, ok := claims[k].(string)
		if ok && strings.Contains(v, ".app.wiz.io") && strings.Contains(v, "api.") {
			cand := v
			if !strings.HasPrefix(v, "http") {
				cand = "https://" + v
			}
			return config.ValidateAPIURL(cand, true)
		}
	}
	for _, k := range []string{"dc", "https://claims.wiz.io/dc"} {
		dc := claimText(claims[k])
		if dc != "" {
			return config.ValidateAPIURL("https://api."+dc+".app.wiz.io/graphql", false)
		}
	}
	return "", nil
}

func claimText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case nil:
		return ""
	}
	return "?" // a structured dc claim is not a data centre name; it fails validation as a host
}

// ---------------------------------------------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------------------------------------------

// Auth is the token cache and refresh logic for one profile.  It is cheap to construct; all state lives in the cache
// file.
type Auth struct {
	profile     string
	cacheFile   string
	lockFile    string
	clock       func() time.Time
	sleep       func(ctx context.Context, d time.Duration) error
	lockTimeout time.Duration
}

// New returns the Auth for a profile ("" selects WIZ_PROFILE, then the default profile).  The profile name is
// validated before any path is built.
func New(profile string) (*Auth, error) {
	p, err := config.SelectedProfile(profile)
	if err != nil {
		return nil, err
	}
	cache, err := config.CachePath(p)
	if err != nil {
		return nil, err
	}
	return &Auth{
		profile: p, cacheFile: cache, lockFile: cache + ".lock",
		clock: time.Now, sleep: sleepCtx, lockTimeout: config.LockTimeout,
	}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return wizerr.New(wizerr.Deadline, "the overall per-call deadline passed")
	case <-t.C:
		return nil
	}
}

// Profile is the selected profile name ("" is the default profile).
func (a *Auth) Profile() string { return a.profile }

// CacheFile is the token cache path.
func (a *Auth) CacheFile() string { return a.cacheFile }

// LoadCache reads the cache.  A missing, corrupt or non-object file reads as empty; an unsafe file is an error.
func (a *Auth) LoadCache() (map[string]any, error) {
	data, found, err := securefs.ReadPrivateFile(a.cacheFile, config.MaxCacheBytes, "token cache file")
	if err != nil {
		return nil, err
	}
	if !found {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return map[string]any{}, nil
	}
	return m, nil
}

// SaveCache writes the cache atomically as flat indent-2 JSON, mode 0600 at creation.
func (a *Auth) SaveCache(m map[string]any) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return wizerr.New(wizerr.Internal, "the token cache cannot be encoded")
	}
	return securefs.WritePrivateFile(a.cacheFile, data, "token cache file")
}

// locked runs fn holding the in-process mutex and the cross-process flock.
func (a *Auth) locked(ctx context.Context, fn func() error) error {
	m := threadLock(a.lockFile)
	m.Lock()
	defer m.Unlock()
	return securefs.WithFileLock(ctx, a.lockFile, a.lockTimeout, fn)
}

func (a *Auth) now() float64 { return float64(a.clock().UnixNano()) / 1e9 }

func (a *Auth) fresh(tok string) bool {
	exp, ok := JWTExp(tok)
	return ok && exp-a.now() >= config.TokenMinRemaining
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func notAuthenticated() *wizerr.Error {
	return wizerr.New(wizerr.AuthRequired, "Not authenticated; log in first").WithDetail("kind", "not_authenticated")
}

// postAuth is the only network call of this package.  A network failure is reduced to its class.
func (a *Auth) postAuth(ctx context.Context, endpoint string, values url.Values) (*netio.Result, error) {
	r, err := netio.PostForm(ctx, endpoint, values, config.AuthTimeout, config.MaxAuthResponseBytes)
	if err == nil {
		return r, nil
	}
	var ne *netio.NetworkError
	if errors.As(err, &ne) {
		kind := "network"
		if !ne.Retryable {
			kind = "invalid_request"
		}
		return nil, wizerr.New(wizerr.HTTPError, "network error talking to the Wiz auth endpoint: "+sanitize.String(ne.Class, 60)).
			WithDetail("kind", kind)
	}
	return nil, err
}

func jsonObject(r *netio.Result, what string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, wizerr.New(wizerr.HTTPError, "invalid JSON from "+what).WithDetail("status", r.Status)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, wizerr.New(wizerr.HTTPError, "invalid JSON from "+what).WithDetail("status", r.Status)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, wizerr.New(wizerr.HTTPError, "unexpected response shape from "+what).WithDetail("status", r.Status)
	}
	return m, nil
}

// refresh rotates the access token.  The caller holds the lock and passes the freshly re-read cache.
func (a *Auth) refresh(ctx context.Context, cache map[string]any) (map[string]any, error) {
	rt, cid := str(cache, "refresh_token"), str(cache, "client_id")
	if rt == "" || cid == "" {
		return nil, wizerr.New(wizerr.AuthRequired, "No refresh token cached; log in again").WithDetail("kind", "no_refresh_token")
	}
	if err := config.CheckToken(rt, config.RefreshToken); err != nil { // use time: a malformed cached value never goes on the wire
		return nil, err
	}
	if err := config.CheckToken(cid, config.RefreshToken); err != nil {
		return nil, err
	}
	r, err := a.postAuth(ctx, config.RefreshURL, url.Values{"client_id": {cid}, "refresh_token": {rt}})
	if err != nil {
		return nil, err
	}
	if netio.IsGatewayBlock(r) {
		return nil, netio.GatewayError(r, config.RefreshURL, "refresh")
	}
	if r.Status != 200 {
		return nil, wizerr.New(wizerr.AuthRequired, "Token refresh failed (refresh token likely expired)").WithDetail("kind", "refresh_failed")
	}
	tok, err := jsonObject(r, "token refresh")
	if err != nil {
		return nil, err
	}
	newAT := str(tok, "access_token")
	if newAT == "" {
		return nil, wizerr.New(wizerr.AuthRequired, "Token refresh returned no access token").WithDetail("kind", "refresh_failed")
	}
	if err := config.CheckToken(newAT, config.AccessToken); err != nil { // store time: refuse before anything is written
		return nil, err
	}
	newRT := str(tok, "refresh_token")
	if newRT != "" {
		if err := config.CheckToken(newRT, config.RefreshToken); err != nil {
			return nil, err
		}
	}
	cache["access_token"] = newAT
	if newRT != "" {
		cache["refresh_token"] = newRT
	}
	if err := a.SaveCache(cache); err != nil {
		return nil, err
	}
	return cache, nil
}

// AccessToken returns a usable access token, refreshing it under the lock when fewer than 60 s remain.
func (a *Auth) AccessToken(ctx context.Context) (string, error) {
	cache, err := a.LoadCache()
	if err != nil {
		return "", err
	}
	tok := str(cache, "access_token")
	if tok == "" {
		return "", notAuthenticated()
	}
	if a.fresh(tok) {
		if err := config.CheckToken(tok, config.AccessToken); err != nil {
			return "", err
		}
		return tok, nil
	}
	var out string
	err = a.locked(ctx, func() error {
		cache, lerr := a.LoadCache() // re-read after taking the lock
		if lerr != nil {
			return lerr
		}
		tok := str(cache, "access_token")
		if tok == "" {
			return notAuthenticated()
		}
		if a.fresh(tok) { // another goroutine or process already refreshed
			out = tok
			return config.CheckToken(tok, config.AccessToken)
		}
		c, rerr := a.refresh(ctx, cache)
		if rerr != nil {
			return rerr
		}
		out = str(c, "access_token")
		return nil
	})
	if err != nil {
		return "", err
	}
	return out, nil
}

// ForceRefresh refreshes after Wiz answered 401 for stale.  If the cache already holds a different, still-fresh token
// (someone else refreshed), that one is used without spending the refresh token again.
func (a *Auth) ForceRefresh(ctx context.Context, stale string) (string, error) {
	var out string
	err := a.locked(ctx, func() error {
		cache, err := a.LoadCache()
		if err != nil {
			return err
		}
		tok := str(cache, "access_token")
		if tok != "" && tok != stale && a.fresh(tok) {
			out = tok
			return config.CheckToken(tok, config.AccessToken)
		}
		c, rerr := a.refresh(ctx, cache)
		if rerr != nil {
			return rerr
		}
		out = str(c, "access_token")
		return nil
	})
	return out, err
}

// ResolveAPIURL: precedence is the explicit argument, WIZ_API_URL, the cached api_url, then the JWT claim.  Each
// source is validated; a failing value is a hard error, never a fallback to the next source.  The value is
// never written to the cache here: only Login with PersistAPIURL persists one.
func (a *Auth) ResolveAPIURL(cli string) (string, error) {
	u := cli
	if u == "" {
		u = config.EnvAPIURL()
	}
	if u != "" {
		return config.ValidateAPIURL(u, false)
	}
	cache, err := a.LoadCache()
	if err != nil {
		return "", err
	}
	if cached := str(cache, "api_url"); cached != "" {
		return config.ValidateAPIURL(cached, false)
	}
	validated, err := JWTAPIURL(str(cache, "access_token"))
	if err != nil {
		return "", err
	}
	if validated == "" {
		return "", wizerr.New(wizerr.ConfigInvalid, "Set the GraphQL endpoint via --api-url or WIZ_API_URL "+
			"(e.g. https://api.us17.app.wiz.io/graphql).").WithDetail("kind", "no_api_url")
	}
	return validated, nil
}

// LoginOptions configures the interactive device-code flow.
type LoginOptions struct {
	// Out receives the prompts.  Every external string in them is sanitized.
	Out io.Writer
	// PollTimeout is the polling window in seconds (default 180).
	PollTimeout int
	// PersistAPIURL, when non-empty, is validated and remembered in the cache (`wiz-graph-client login --api-url`).
	PersistAPIURL string
}

func timing(v any, def int) (int, bool) {
	switch t := v.(type) {
	case nil:
		return def, true
	case json.Number:
		f, err := strconv.ParseFloat(t.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > 1e12 {
			return 0, false
		}
		return int(f), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

func say(out io.Writer, s string) {
	if out != nil {
		_, _ = io.WriteString(out, s)
	}
}

// Login runs the device-code flow and caches the tokens.  It is interactive (browser SSO).
func (a *Auth) Login(ctx context.Context, opt LoginOptions) error {
	if opt.PollTimeout == 0 {
		opt.PollTimeout = 180
	}
	persist := ""
	if opt.PersistAPIURL != "" {
		v, err := config.ValidateAPIURL(opt.PersistAPIURL, false)
		if err != nil {
			return err
		}
		persist = v
	}
	r, err := a.postAuth(ctx, config.DeviceURL, nil)
	if err != nil {
		return err
	}
	if netio.IsGatewayBlock(r) {
		return netio.GatewayError(r, config.DeviceURL, "login")
	}
	if r.Status != 200 {
		return wizerr.New(wizerr.HTTPError, "device authorization request failed: HTTP "+strconv.Itoa(r.Status)).WithDetail("status", r.Status)
	}
	dev, err := jsonObject(r, "device authorization")
	if err != nil {
		return err
	}
	deviceCode := str(dev, "device_code")
	if deviceCode == "" {
		return wizerr.New(wizerr.HTTPError, "device authorization response had no device_code").WithDetail("status", r.Status)
	}
	verify := str(dev, "verification_uri_complete")
	if verify == "" {
		verify = str(dev, "verification_uri")
	}
	interval, ok1 := timing(dev["interval"], 5)
	expires, ok2 := timing(dev["expires_in"], opt.PollTimeout)
	if !ok1 || !ok2 {
		return wizerr.New(wizerr.HTTPError, "device authorization response had non-numeric timing fields").WithDetail("status", 200)
	}
	// the IdP does not get to choose a tight loop (interval 0), a negative sleep or an unbounded wait.
	if interval < config.PollIntervalMin {
		interval = config.PollIntervalMin
	}
	if interval > config.PollIntervalMax {
		interval = config.PollIntervalMax
	}
	wait := expires
	if wait > opt.PollTimeout+60 { // never longer than the device code's own expiry, never unbounded
		wait = opt.PollTimeout + 60
	}
	if wait < 0 {
		wait = 0
	}
	// The link is shown to a person who then signs in with SSO, so it is checked like a destination: a link to a look-alike host
	// is refused, not printed.
	if verify, err = config.ValidateVerificationURL(verify); err != nil {
		return err
	}
	say(opt.Out, "\n  Open this URL in your browser, log in via SSO, and click Authorize:\n\n")
	say(opt.Out, "      "+verify+"\n\n")
	say(opt.Out, "  Waiting for authorization (up to "+strconv.Itoa(wait)+"s)...\n")

	deadline := a.clock().Add(time.Duration(wait) * time.Second)
	for a.clock().Before(deadline) {
		d := time.Duration(interval) * time.Second
		if left := deadline.Sub(a.clock()); left < d {
			d = left // never sleep past the expiry
		}
		if err := a.sleep(ctx, d); err != nil {
			return err
		}
		pr, err := a.postAuth(ctx, config.DeviceURL, url.Values{"device_code": {deviceCode}})
		if err != nil {
			return err
		}
		if pr.Status == 200 {
			tok, jerr := jsonObject(pr, "device authorization")
			if jerr != nil {
				return jerr
			}
			if str(tok, "access_token") != "" {
				return a.storeLogin(ctx, tok, persist, opt.Out)
			}
			continue
		}
		// authorization_pending / slow_down are expected while you click through
		errText := ""
		if body, jerr := jsonObject(pr, "device authorization"); jerr == nil {
			errText = str(body, "error")
		} else {
			errText = string(pr.Body[:min(len(pr.Body), 80)])
		}
		switch errText {
		case "slow_down":
			interval = min(interval+2, config.PollIntervalMax)
		case "authorization_pending", "pending", "":
		default:
			say(opt.Out, "  ... "+sanitize.String(errText, 80)+"\n")
		}
	}
	return wizerr.New(wizerr.AuthRequired, "Device authorization timed out").WithDetail("kind", "device_timeout")
}

func (a *Auth) storeLogin(ctx context.Context, tok map[string]any, persistURL string, out io.Writer) error {
	// store time: validate every value before anything is written
	newAT := str(tok, "access_token")
	if err := config.CheckToken(newAT, config.AccessToken); err != nil {
		return err
	}
	newRT, hasRT := tok["refresh_token"].(string)
	if v := tok["refresh_token"]; v != nil && !hasRT {
		return config.CheckToken("", config.RefreshToken) // a non-string value is not a token
	}
	if hasRT {
		if err := config.CheckToken(newRT, config.RefreshToken); err != nil {
			return err
		}
	}
	newCID, hasCID := tok["client_id"].(string)
	if v := tok["client_id"]; v != nil && !hasCID {
		return config.CheckToken("", config.RefreshToken)
	}
	if hasCID {
		if err := config.CheckToken(newCID, config.RefreshToken); err != nil {
			return err
		}
	}
	err := a.locked(ctx, func() error {
		cache, lerr := a.LoadCache()
		if lerr != nil {
			return lerr
		}
		cache["access_token"] = newAT
		if hasRT {
			cache["refresh_token"] = newRT
		}
		if hasCID {
			cache["client_id"] = newCID
		}
		if persistURL != "" {
			cache["api_url"] = persistURL
		}
		return a.SaveCache(cache)
	})
	if err != nil {
		return err
	}
	say(out, "  Authorized. Tokens cached at "+sanitize.String(a.cacheFile, 120)+"\n")
	return nil
}

// EnsureLogin makes sure a valid token is cached.  When none is usable and interactive is true it runs the device
// login; otherwise it returns the AUTH_REQUIRED error unchanged, so an unattended caller never waits on a browser.
func (a *Auth) EnsureLogin(ctx context.Context, interactive bool, out io.Writer) error {
	_, err := a.AccessToken(ctx)
	if err == nil {
		return nil
	}
	e := wizerr.Of(err)
	if !interactive || e == nil || e.Code != wizerr.AuthRequired {
		return err
	}
	switch e.Kind() {
	case "not_authenticated", "no_refresh_token", "refresh_failed", "bad_token":
		return a.Login(ctx, LoginOptions{Out: out})
	}
	return err
}
