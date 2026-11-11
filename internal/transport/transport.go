// Package transport is the GraphQL transport: read-only gate, rate limit, retry, gateway detection, typed errors
//.
//
// Behaviour carried over from wrapper.gql: up to 10 attempts, exponential backoff capped at 30 s, 90 s timeout, 429
// with Retry-After (integer seconds or an HTTP date), 5xx and invalid-JSON retry, network errors retried, the 4xx body
// surfaced because Wiz names the bad field (sanitized and length-capped, the control), partial data with errors is a failure.
//
// Changed on purpose:
//   - every document passes the read-only gate and is serialized exactly once (gate.BuildRequestBody, the control);
//   - a Wiz-origin 401 forces ONE token refresh (re-reading the cache under the lock) and re-checks the API host before
//     the retry; a second 401 is AUTH_REQUIRED instead of nine more identical retries;
//   - a gateway-origin 401, 403 or 407 fails fast and never triggers a refresh;
//   - a per-profile rate limit shared across processes (default 2 rps);
//   - errors are typed (internal/errors); nothing here exits the process.
//
// Token handling: the access token is passed to netio per request and is not stored in this package.  A network
// failure is reduced to its class name by netio and never formatted with its own text.
package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/gate"
	"github.com/HanselGray/wiz-graph-ql-client/internal/netio"
	"github.com/HanselGray/wiz-graph-ql-client/internal/sanitize"
)

// TokenSource is what the transport needs from auth.  Implementations never log or print a token.
type TokenSource interface {
	AccessToken(ctx context.Context) (string, error)
	ForceRefresh(ctx context.Context, stale string) (string, error)
}

// Limiter paces requests.  A nil Limiter means no pacing.
type Limiter interface {
	Wait(ctx context.Context) error
}

// Transport posts gated GraphQL documents.
type Transport struct {
	tokens      TokenSource
	apiURL      func() (string, error)
	limiter     Limiter
	sleep       func(ctx context.Context, d time.Duration) error
	now         func() time.Time
	maxAttempts int
	timeout     time.Duration
}

// New builds a Transport.  apiURL is called before every request and again after a forced refresh; its result is
// validated each time.
func New(tokens TokenSource, apiURL func() (string, error), limiter Limiter) *Transport {
	return &Transport{
		tokens: tokens, apiURL: apiURL, limiter: limiter,
		sleep: SleepCtx, now: time.Now,
		maxAttempts: config.GQLMaxAttempts, timeout: config.GQLTimeout,
	}
}

// SleepCtx sleeps for d or until ctx is done (DEADLINE).
func SleepCtx(ctx context.Context, d time.Duration) error {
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

func (t *Transport) url() (string, error) {
	raw, err := t.apiURL()
	if err != nil {
		return "", err
	}
	return config.ValidateAPIURL(raw, false)
}

func backoff(attempt int) time.Duration {
	d := time.Duration(1) << uint(min(attempt, 20)) * time.Second
	if d > config.BackoffCap {
		d = config.BackoffCap
	}
	return d
}

// ParseRetryAfter is the wait for a 429: integer seconds or an HTTP date; anything else falls back to the backoff.
func ParseRetryAfter(value string, present bool, attempt int, now time.Time) time.Duration {
	fallback := time.Duration(1) << uint(min(attempt, 20)) * time.Second
	if !present {
		return fallback
	}
	v := strings.TrimSpace(value)
	if v != "" && isDigits(v) {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n > int64(config.BackoffCap/time.Second) {
			return config.BackoffCap // larger than any cap; the caller caps it anyway
		}
		return time.Duration(n) * time.Second
	}
	when, err := http.ParseTime(v)
	if err != nil {
		return fallback
	}
	if d := when.Sub(now); d > 0 {
		return d
	}
	return 0
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func truthy(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	switch s {
	case "", "null", "false", "0", `""`, "[]", "{}":
		return false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f == 0 {
		return false
	}
	return true
}

// Gql sends one read-only document and returns the response's data value.  Everything between the caller and the
// network happens here: gate, rate limit, token, retries.
func (t *Transport) Gql(ctx context.Context, query string, variables json.RawMessage, operationName *string) (json.RawMessage, error) {
	body, _, err := gate.BuildRequestBody(query, variables, operationName) // gate + serialize ONCE
	if err != nil {
		return nil, err
	}
	url, err := t.url()
	if err != nil {
		return nil, err
	}
	token, err := t.tokens.AccessToken(ctx) // use time: nothing odd reaches a header; netio re-checks at the sink
	if err != nil {
		return nil, err
	}
	refreshed := false
	for attempt := 0; attempt < t.maxAttempts; attempt++ {
		last := attempt == t.maxAttempts-1
		if ctx.Err() != nil {
			return nil, wizerr.New(wizerr.Deadline, "the overall per-call deadline passed")
		}
		if t.limiter != nil {
			if err := t.limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}
		r, err := netio.PostJSON(ctx, url, token, body, t.timeout, config.MaxResponseBytes)
		if err != nil {
			var ne *netio.NetworkError
			if !errors.As(err, &ne) {
				return nil, err // typed already: redirect, limit, config, auth
			}
			if !ne.Retryable {
				return nil, wizerr.New(wizerr.HTTPError, "The request could not be built ("+sanitize.String(ne.Class, 60)+
					"); not retrying").WithDetail("kind", "invalid_request")
			}
			if last {
				return nil, wizerr.New(wizerr.RetryExhausted, "Network error talking to Wiz after "+strconv.Itoa(t.maxAttempts)+
					" attempts: "+sanitize.String(ne.Class, 60)).WithDetail("kind", "network")
			}
			if err := t.sleep(ctx, backoff(attempt)); err != nil {
				return nil, err
			}
			continue
		}
		if r.Status == 429 {
			ra, present := r.Header.Get("Retry-After"), len(r.Header.Values("Retry-After")) > 0
			d := min(ParseRetryAfter(ra, present, attempt, t.now()), config.BackoffCap)
			if err := t.sleep(ctx, d); err != nil {
				return nil, err
			}
			continue
		}
		if netio.IsGatewayBlock(r) {
			return nil, netio.GatewayError(r, url, "graphql")
		}
		if r.Status == 401 {
			if refreshed {
				return nil, wizerr.New(wizerr.AuthRequired, "Wiz rejected the access token again after a refresh (HTTP 401); "+
					"log in again").WithDetail("kind", "rejected")
			}
			token, err = t.tokens.ForceRefresh(ctx, token) // re-reads the cache under the lock
			if err != nil {
				return nil, err
			}
			if err := config.CheckToken(token, config.AccessToken); err != nil {
				return nil, err
			}
			if url, err = t.url(); err != nil { // re-run the host check before the retry
				return nil, err
			}
			refreshed = true
			continue
		}
		if r.Status >= 500 { // transient server side; retry with backoff
			if last {
				return nil, wizerr.New(wizerr.RetryExhausted, "Wiz returned HTTP "+strconv.Itoa(r.Status)+" after "+
					strconv.Itoa(t.maxAttempts)+" attempts.").WithDetail("kind", "http5xx")
			}
			if err := t.sleep(ctx, backoff(attempt)); err != nil {
				return nil, err
			}
			continue
		}
		if r.Status < 200 || r.Status >= 300 {
			// Surface a genuine 4xx GraphQL error body (Wiz names the exact bad field or type).
			return nil, httpError(r)
		}
		data, retry, err := parseSuccess(r.Body)
		if err != nil {
			return nil, err
		}
		if retry { // a truncated or blip response can also surface as invalid JSON
			if last {
				return nil, wizerr.New(wizerr.RetryExhausted, "Wiz returned an unparseable response after retries.").WithDetail("kind", "bad_json")
			}
			if err := t.sleep(ctx, backoff(attempt)); err != nil {
				return nil, err
			}
			continue
		}
		return data, nil
	}
	return nil, wizerr.New(wizerr.RetryExhausted, "Exhausted retries talking to Wiz; try again later.").WithDetail("kind", "exhausted")
}

func httpError(r *netio.Result) error {
	body := r.Body
	var detail string
	if json.Valid(body) {
		detail = sanitize.JSONBlock(body, sanitize.BodyLimit)
	} else { // F5: the same typed, capped handling when the body is not parseable or is too deeply nested
		n := min(len(body), sanitize.BodyLimit)
		detail = sanitize.String(string(body[:n]), sanitize.BodyLimit)
	}
	return wizerr.New(wizerr.HTTPError, "HTTP "+strconv.Itoa(r.Status)+" from Wiz GraphQL.").
		WithDetail("kind", "graphql_http").WithDetail("status", r.Status).WithDetail("body", detail)
}

// parseSuccess decodes a 2xx body.  retry is true when the body is not valid JSON.
func parseSuccess(body []byte) (data json.RawMessage, retry bool, err error) {
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	trimmed := bytes.TrimSpace(body)
	if jerr := json.Unmarshal(body, &env); jerr != nil {
		var ute *json.UnmarshalTypeError
		switch {
		case strings.Contains(jerr.Error(), "exceeded max depth"):
			return nil, false, wizerr.New(wizerr.LimitExceeded, "response too deeply nested or too large to parse")
		case errors.As(jerr, &ute) && json.Valid(body):
			return nil, false, wizerr.New(wizerr.HTTPError, "response is not a JSON object").WithDetail("kind", "response")
		}
		return nil, true, nil
	}
	if len(trimmed) == 0 || trimmed[0] != '{' { // null decodes into an empty struct without error
		return nil, false, wizerr.New(wizerr.HTTPError, "response is not a JSON object").WithDetail("kind", "response")
	}
	if truthy(env.Errors) {
		return nil, false, wizerr.New(wizerr.GraphQLError, "GraphQL errors:").
			WithDetail("body", sanitize.JSONBlock(env.Errors, sanitize.BodyLimit))
	}
	if env.Data == nil {
		return nil, false, wizerr.New(wizerr.HTTPError, "response has neither data nor errors").WithDetail("kind", "response")
	}
	return env.Data, false, nil
}
