// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// JWT builds an unsigned JWT-shaped access token with the given claims.  mark is embedded as the "mark" claim so a test
// can tell tokens apart.
func JWT(mark string, exp time.Time, extra map[string]any) string {
	claims := map[string]any{"exp": exp.Unix(), "mark": mark}
	for k, v := range extra {
		claims[k] = v
	}
	hdr, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	pl, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl) + ".sig"
}

// FreshJWT is a token that expires in 15 minutes.
func FreshJWT(mark string) string { return JWT(mark, time.Now().Add(15*time.Minute), nil) }

// ExpiredJWT is a token that expired an hour ago.
func ExpiredJWT(mark string) string { return JWT(mark, time.Now().Add(-time.Hour), nil) }

// Home is an isolated token directory.
type Home struct {
	Dir   string // the 0700 state directory
	Cache string // the token cache path
}

// NewHome creates a private state directory and points WIZ_TOKEN_CACHE at it.  When a fake is running (Main), config.json in the
// directory names its proxy and CA.  Rate limiting is turned off unless a test turns it on.
func NewHome(t testing.TB) *Home {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".wiz")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h := &Home{Dir: dir, Cache: filepath.Join(dir, "tokens.json")}
	if Default != nil {
		if err := os.WriteFile(filepath.Join(dir, "config.json"), Default.ConfigJSON(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WIZ_TOKEN_CACHE", h.Cache)
	t.Setenv("HOME", root)
	t.Setenv("WIZ_RATE_LIMIT_RPS", "0")
	t.Setenv("WIZ_PROFILE", "")
	t.Setenv("WIZ_API_URL", "")
	return h
}

// WriteCache writes the cache file with mode 0600.
func (h *Home) WriteCache(t testing.TB, m map[string]any) {
	t.Helper()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.Cache, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// ReadCache reads the cache file.
func (h *Home) ReadCache(t testing.TB) map[string]any {
	t.Helper()
	b, err := os.ReadFile(h.Cache)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Itoa is strconv.Itoa for brevity in tests.
func Itoa(n int) string { return strconv.Itoa(n) }

// GoodCache is a cache with a fresh access token.
func GoodCache(mark, apiURL string) map[string]any {
	m := map[string]any{"access_token": FreshJWT(mark), "refresh_token": "RT0", "client_id": "cid"}
	if apiURL != "" {
		m["api_url"] = apiURL
	}
	return m
}
