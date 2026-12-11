// SPDX-License-Identifier: Apache-2.0

// Package config holds the constants, limits, profile names, cache paths and the API host allowlist.
//
// This is the one place that decides where a credential may be sent and where it may be stored.
// Extending the host allowlist is a code change, never a flag or an environment variable.
//
// Environment variables read here (all optional):
//
//	WIZ_TOKEN_CACHE     path of the DEFAULT profile's token cache (default ~/.wiz/tokens.json)
//	WIZ_PROFILE         profile name when none is passed explicitly
//	WIZ_API_URL         GraphQL endpoint; validated like every other source
//	WIZ_RATE_LIMIT_RPS  requests per second per profile (default 2; 0 disables the limiter)
//
// Nothing here reads a credential from the environment.
package config

import (
	"math"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// Auth host: a constant, not overridable.
const (
	AuthHost   = "auth.app.wiz.io"
	AuthBase   = "https://" + AuthHost
	DeviceURL  = AuthBase + "/api/token/device"
	RefreshURL = AuthBase + "/api/token/device/refresh"
)

// Transport behaviour.
const (
	GQLMaxAttempts    = 10
	GQLTimeout        = 90 * time.Second
	AuthTimeout       = 30 * time.Second
	BackoffCap        = 30 * time.Second
	DefaultRPS        = 2.0
	MinRPS            = 1.0 / 300 // a slower limit than one request per 300 s is refused: the limiter's 10 minute horizon would discard it
	TokenMinRemaining = 60        // refresh when fewer than this many seconds are left
	PollIntervalMin   = 1         // device-flow polling bounds in seconds
	PollIntervalMax   = 60
	LockTimeout       = 120 * time.Second
	// CallDeadline is the overall per-call deadline of a bridge call: 10 attempts x 90 s, plus backoff capped at
	// 30 s per wait (270 s), plus the 120 s lock wait, plus margin.
	CallDeadline = 1320 * time.Second
)

// Size limits.
const (
	MaxDocBytes          = 256 * 1024
	MaxNesting           = 32
	MaxTokens            = 50_000
	MaxVariablesBytes    = 1024 * 1024
	MaxResponseBytes     = 64 * 1024 * 1024
	MaxOutputBytes       = 2 * MaxResponseBytes // what `query` writes after indenting; a response is checked against MaxResponseBytes first
	MaxAuthResponseBytes = 1024 * 1024
	MaxCacheBytes        = 1024 * 1024
	MaxRequestBytes      = 2 * 1024 * 1024 // bridge stdin
	MaxVariablesDepth    = 16
)

// API host allowlist: api.<data-centre>.app.wiz.io and nothing else.  Other names under app.wiz.io (the auth host, a docs or portal
// host) are not API endpoints and never receive a bearer token.
const (
	APIHostSuffix = ".app.wiz.io"
	APIHostApex   = "app.wiz.io"
	APIPath       = "/graphql"
	maxURLLen     = 2048
)

const label = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`

// scheme, host, optional :443, optional fixed path.  No userinfo, query, fragment, backslash or whitespace can
// match.  Applied with a full match on an ASCII-only string.
var apiURLRE = regexp.MustCompile(`\Ahttps://(api\.` + label + `\.app\.wiz\.io)(?::443)?(/graphql)?\z`)

// ValidateAPIURL returns the normalized https://<host>/graphql or a CONFIG_INVALID error (a hard error).  The
// caller must not catch the error and try another source.  allowMissingPath is for values derived from a JWT claim,
// which may carry only a host.
func ValidateAPIURL(url string, allowMissingPath bool) (string, error) {
	if url == "" || len(url) > maxURLLen || !isASCII(url) {
		return "", wizerr.New(wizerr.ConfigInvalid, "api_url rejected: empty, not ASCII text, or too long")
	}
	if len(url) < 8 || !strings.EqualFold(url[:8], "https://") {
		return "", wizerr.New(wizerr.ConfigInvalid, "api_url rejected: scheme must be https")
	}
	// Only the scheme and the host are case-insensitive; the fixed path is compared as written.
	rest := url[8:]
	hostEnd := len(rest)
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		hostEnd = i
	}
	normalized := "https://" + strings.ToLower(rest[:hostEnd]) + rest[hostEnd:]
	m := apiURLRE.FindStringSubmatch(normalized)
	if m == nil {
		return "", wizerr.New(wizerr.ConfigInvalid, "api_url rejected: must be https://api.<data-centre>.app.wiz.io[:443]/graphql "+
			"(no userinfo, query, fragment, other port or path): "+sanitize.String(url, 80))
	}
	host, path := m[1], m[2]
	if path == "" && !allowMissingPath {
		return "", wizerr.New(wizerr.ConfigInvalid, "api_url rejected: path must be "+APIPath)
	}
	return "https://" + host + APIPath, nil
}

// ValidateVerificationURL checks the sign-in link that the device flow asks the user to open: https, printable ASCII only (so a look-alike
// letter from another script cannot pass), no credentials, no other port, and the host app.wiz.io or a name under it.  The link is
// printed for a person to follow, so a link to any other host, which would be a phishing page, is refused and never shown.  It
// returns the link unchanged.
func ValidateVerificationURL(raw string) (string, error) {
	bad := wizerr.New(wizerr.HTTPError, "the sign-in link from the device authorization is not an https link to a Wiz host; refusing to show it").
		WithDetail("kind", "verification_uri")
	if raw == "" || len(raw) > maxURLLen || !isASCII(raw) {
		return "", bad
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f || raw[i] == '\\' {
			return "", bad
		}
	}
	u, err := neturl.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Port() != "" && u.Port() != "443") {
		return "", bad
	}
	host := strings.ToLower(u.Hostname())
	if host != APIHostApex && !(strings.HasSuffix(host, APIHostSuffix) && verifyHostRE.MatchString(host)) {
		return "", bad
	}
	return raw, nil
}

var verifyHostRE = regexp.MustCompile(`\A(?:` + label + `\.)+app\.wiz\.io\z`)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Profiles and cache paths.
var profileRE = regexp.MustCompile(`\A[a-z0-9][a-z0-9-]{0,31}\z`)

// DefaultCache is the default profile's cache location.
const DefaultCache = "~/.wiz/tokens.json"

// ValidateProfile: "" means the default profile.  Anything else must fully match the profile regex before a path is
// built.
func ValidateProfile(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	if !profileRE.MatchString(name) {
		return "", wizerr.New(wizerr.ConfigInvalid, "profile name rejected: must match ^[a-z0-9][a-z0-9-]{0,31}$: "+sanitize.String(name, 40))
	}
	return name, nil
}

// SelectedProfile: explicit argument > WIZ_PROFILE > default.
func SelectedProfile(explicit string) (string, error) {
	if explicit == "" {
		explicit = os.Getenv("WIZ_PROFILE")
	}
	return ValidateProfile(explicit)
}

func expandHome(path string) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", wizerr.New(wizerr.ConfigInvalid, "cannot determine the home directory (HOME is not set)")
		}
		path = filepath.Join(home, path[1:])
	}
	return filepath.Abs(path)
}

// DefaultCachePath is the default profile's token cache: WIZ_TOKEN_CACHE or ~/.wiz/tokens.json.
func DefaultCachePath() (string, error) {
	raw := os.Getenv("WIZ_TOKEN_CACHE")
	if raw == "" {
		raw = DefaultCache
	}
	return expandHome(raw)
}

// CachePath: the default profile uses the flat file (WIZ_TOKEN_CACHE honoured); a named profile x uses
// tokens-x.json in the same directory.  The name is validated first.
func CachePath(profile string) (string, error) {
	profile, err := ValidateProfile(profile)
	if err != nil {
		return "", err
	}
	base, err := DefaultCachePath()
	if err != nil {
		return "", err
	}
	if profile == "" {
		return base, nil
	}
	return filepath.Join(filepath.Dir(base), "tokens-"+profile+".json"), nil
}

// StateDir is the directory that holds the token cache of the default profile: ~/.wiz unless WIZ_TOKEN_CACHE moves it.
// The lock files, the rate-limit state and config.json live beside the cache, so they inherit the private-file checks.
func StateDir() (string, error) {
	base, err := DefaultCachePath()
	if err != nil {
		return "", err
	}
	return filepath.Dir(base), nil
}

// RateStatePath is the cross-process rate-limit state file of a profile.
func RateStatePath(profile string) (string, error) {
	profile, err := ValidateProfile(profile)
	if err != nil {
		return "", err
	}
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	if profile == "" {
		profile = "default"
	}
	return filepath.Join(dir, "ratelimit-"+profile+".state"), nil
}

// RateLimitRPS is WIZ_RATE_LIMIT_RPS, default 2; 0 disables the limiter (availability only).
func RateLimitRPS() (float64, error) {
	raw := os.Getenv("WIZ_RATE_LIMIT_RPS")
	if raw == "" {
		return DefaultRPS, nil
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return 0, wizerr.New(wizerr.ConfigInvalid, "WIZ_RATE_LIMIT_RPS must be a number, got "+sanitize.String(raw, 20))
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, wizerr.New(wizerr.ConfigInvalid, "WIZ_RATE_LIMIT_RPS must be a finite number >= 0")
	}
	if v > 0 && v < MinRPS {
		return 0, wizerr.New(wizerr.ConfigInvalid, "WIZ_RATE_LIMIT_RPS is below one request per 300 s, which the limiter cannot hold; use 0 to turn it off")
	}
	// A value so small that the interval overflows time.Duration would wrap around and turn the limiter off by accident
	//.  Refuse it; 0 is the explicit way to disable the limiter.
	if v > 0 && float64(time.Second)/v >= float64(math.MaxInt64) {
		return 0, wizerr.New(wizerr.ConfigInvalid, "WIZ_RATE_LIMIT_RPS is so small that the interval overflows; use 0 to disable the limiter")
	}
	return v, nil
}

// EnvAPIURL is WIZ_API_URL ("" when unset).
func EnvAPIURL() string { return os.Getenv("WIZ_API_URL") }
