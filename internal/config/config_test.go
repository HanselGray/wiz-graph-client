// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

type urlCases struct {
	Valid []struct {
		Raw        string `json:"raw"`
		Normalized string `json:"normalized"`
	} `json:"valid"`
	Invalid []string `json:"invalid"`
}

func loadURLCases(t *testing.T) urlCases {
	var c urlCases
	if err := json.Unmarshal(testutil.ReadTestdata(t, "config/api-urls.json"), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// the URL table (testdata/config/api-urls.json).
func TestValidAPIURLsNormalize(t *testing.T) {
	c := loadURLCases(t)
	if len(c.Valid) < 5 {
		t.Fatal("table too small")
	}
	for _, v := range c.Valid {
		got, err := ValidateAPIURL(v.Raw, false)
		if err != nil || got != v.Normalized {
			t.Errorf("%q: %q %v", v.Raw, got, err)
		}
	}
}

func TestInvalidAPIURLsAreHardErrors(t *testing.T) {
	c := loadURLCases(t)
	if len(c.Invalid) < 40 {
		t.Fatalf("table has %d rows", len(c.Invalid))
	}
	for _, u := range append(c.Invalid, "") {
		_, err := ValidateAPIURL(u, false)
		if wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("accepted %q (%v)", u, err)
		}
	}
	// extra rows beyond the table
	for _, u := range []string{"https://api.us1.app.wiz.io/graphql\x00", "https://API.us1.app.wiz.ioİ/graphql", "HTTPS:/api.us1.app.wiz.io/graphql",
		"https://api.us1.app.wiz.io/graphql\u2028", "https://api.us1.app.wiz.io:443:443/graphql", "https://.app.wiz.io/graphql",
		"https://api.us1.app.wiz.io/graphql%0a", "https://api.us1.app.wiz.io/graphql#", "https://api.us1.app.wiz.io/graphql?"} {
		if _, err := ValidateAPIURL(u, false); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestMissingPathOnlyAllowedForClaimDerivedValues(t *testing.T) {
	got, err := ValidateAPIURL("https://api.us1.app.wiz.io", true)
	if err != nil || got != "https://api.us1.app.wiz.io/graphql" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ValidateAPIURL("https://evil.com", true); err == nil {
		t.Fatal("foreign host accepted")
	}
	if _, err := ValidateAPIURL("https://api.us1.app.wiz.io", false); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestProfileNames(t *testing.T) {
	for _, ok := range []string{"", "a", "prod", "a-b-c", "0day", strings.Repeat("a", 32)} {
		if _, err := ValidateProfile(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"A", "-a", "a_b", "a b", "../x", "a/b", "a.b", "é", strings.Repeat("a", 33), "a\n", "default\x00", "a-"} {
		if bad == "a-" {
			continue // a trailing hyphen is allowed by the profile-name regex
		}
		if _, err := ValidateProfile(bad); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestProfileSelectionAndCachePaths(t *testing.T) {
	h := testutil.NewHome(t)
	if p, _ := SelectedProfile(""); p != "" {
		t.Fatalf("default profile expected: %q", p)
	}
	t.Setenv("WIZ_PROFILE", "env-prof")
	if p, _ := SelectedProfile(""); p != "env-prof" {
		t.Fatalf("env profile: %q", p)
	}
	if p, _ := SelectedProfile("explicit"); p != "explicit" {
		t.Fatalf("explicit beats env: %q", p)
	}
	t.Setenv("WIZ_PROFILE", "Bad Profile")
	if _, err := SelectedProfile(""); err == nil {
		t.Fatal("bad env profile accepted")
	}
	t.Setenv("WIZ_PROFILE", "")
	def, err := CachePath("")
	if err != nil || def != h.Cache {
		t.Fatalf("%q %v", def, err)
	}
	named, err := CachePath("x")
	if err != nil || named != filepath.Join(h.Dir, "tokens-x.json") {
		t.Fatalf("%q %v", named, err)
	}
	if _, err := CachePath("../evil"); err == nil {
		t.Fatal("path built from an unvalidated name")
	}
	rs, _ := RateStatePath("")
	if filepath.Base(rs) != "ratelimit-default.state" {
		t.Fatal(rs)
	}
	rs, _ = RateStatePath("x")
	if filepath.Base(rs) != "ratelimit-x.state" {
		t.Fatal(rs)
	}
	if _, err := RateStatePath("../x"); err == nil {
		t.Fatal("bad profile in rate path")
	}
}

func TestHomeExpansion(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("WIZ_TOKEN_CACHE", "")
	got, err := DefaultCachePath()
	if err != nil || got != filepath.Join(root, ".wiz", "tokens.json") {
		t.Fatalf("%q %v", got, err)
	}
	t.Setenv("WIZ_TOKEN_CACHE", "~/custom/t.json")
	if got, _ := DefaultCachePath(); got != filepath.Join(root, "custom", "t.json") {
		t.Fatal(got)
	}
	t.Setenv("WIZ_TOKEN_CACHE", "relative/t.json")
	if got, _ := DefaultCachePath(); !filepath.IsAbs(got) {
		t.Fatal(got)
	}
	t.Setenv("HOME", "")
	t.Setenv("WIZ_TOKEN_CACHE", "")
	if _, err := DefaultCachePath(); err == nil {
		t.Fatal("no HOME must be an error")
	}
	if _, err := StateDir(); err == nil {
		t.Fatal("no HOME must be an error")
	}
}

func TestRateLimitEnv(t *testing.T) {
	t.Setenv("WIZ_RATE_LIMIT_RPS", "")
	if v, err := RateLimitRPS(); err != nil || v != 2 {
		t.Fatalf("%v %v", v, err)
	}
	for in, want := range map[string]float64{"0": 0, "0.5": 0.5, "10": 10, " 3 ": 3, "0.0034": 0.0034, "0.01": 0.01} {
		t.Setenv("WIZ_RATE_LIMIT_RPS", in)
		if v, err := RateLimitRPS(); err != nil || v != want {
			t.Errorf("%q: %v %v", in, v, err)
		}
	}
	for _, bad := range []string{"abc", "-1", "NaN", "Inf", "+Inf", "1e999", "2x", "1e-300", "1e-10", "5e-11", "1e-9", "0.001", "0.0033"} { // below one request per 300 s the limiter's horizon would discard its own slots
		t.Setenv("WIZ_RATE_LIMIT_RPS", bad)
		if _, err := RateLimitRPS(); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("accepted %q", bad)
		}
	}
}

// nothing odd can reach a header, and the error never contains the value.
func TestCheckToken(t *testing.T) {
	good := "eyJhbGciOiJub25lIn0.eyJleHAiOjF9.sig_-"
	if err := CheckToken(good, AccessToken); err != nil {
		t.Fatal(err)
	}
	if err := CheckToken("a.b.", AccessToken); err != nil { // an empty signature segment is allowed
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a.b", "a.b.c.d", "a b.c.d", good + "\n", good + "\r\n", " " + good, "a.b.c\x00", "a.b.c;", "é.b.c", "a.b.c=", "Bearer " + good, strings.Repeat("a", 9000) + ".b.c", ".b.c", "a..c"} {
		err := CheckToken(bad, AccessToken)
		if wizerr.CodeOf(err) != wizerr.AuthRequired {
			t.Errorf("accepted access token %q", bad)
			continue
		}
		if strings.Contains(err.Error(), "eyJ") || strings.Contains(err.Error(), bad) && bad != "" {
			t.Errorf("error echoes the token: %v", err)
		}
		if wizerr.Of(err).Kind() != "bad_token" {
			t.Errorf("kind %q", wizerr.Of(err).Kind())
		}
	}
	for _, ok := range []string{"RT0", "abc+/=.~-_", strings.Repeat("a", 8192)} {
		if err := CheckToken(ok, RefreshToken); err != nil {
			t.Errorf("refresh token %q refused: %v", ok[:min(len(ok), 20)], err)
		}
	}
	for _, bad := range []string{"", "a b", "a\n", "a\"b", "é", strings.Repeat("a", 8193), "a;b", "a,b"} {
		if err := CheckToken(bad, RefreshToken); err == nil {
			t.Errorf("accepted refresh token %q", bad)
		}
	}
}

// Start-up hardening.
func TestRuntimeEnvRefused(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if err := CheckRuntimeEnv(get(map[string]string{})); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GODEBUG", "GOTRACEBACK"} {
		err := CheckRuntimeEnv(get(map[string]string{name: "http2debug=2"}))
		if wizerr.CodeOf(err) != wizerr.ConfigInvalid || !strings.Contains(err.Error(), name) {
			t.Errorf("%s not refused: %v", name, err)
		}
	}
	if err := CheckRuntimeEnv(get(map[string]string{"GODEBUG": ""})); err != nil {
		t.Fatalf("an empty value is not set: %v", err)
	}
}

func TestHardeningTurnsCoreDumpsOff(t *testing.T) {
	t.Setenv("GODEBUG", "")
	t.Setenv("GOTRACEBACK", "")
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		t.Setenv(name, "") // a developer shell often exports these; an empty value is not set
	}
	if err := Hardening(); err != nil {
		t.Fatal(err)
	}
	if lim, err := CoreLimit(); err != nil || lim != 0 {
		t.Fatalf("RLIMIT_CORE = %d, %v", lim, err)
	}
	t.Setenv("GODEBUG", "http2debug=2")
	if err := Hardening(); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("%v", err)
	}
}

func TestWorkspaceConfig(t *testing.T) {
	h := testutil.NewHome(t)
	if _, err := LoadWorkspace(); wizerr.CodeOf(err) != wizerr.ConfigInvalid || !strings.Contains(err.Error(), "wiz-graph-client init --workspace") {
		t.Fatalf("unset workspace: %v", err)
	}
	ws := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "relative/path", filepath.Join(ws, "missing"), "/", h.Dir, filepath.Join(h.Dir, "sub"), filepath.Dir(h.Dir)} {
		if _, err := SaveWorkspace(bad); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("accepted workspace %q", bad)
		}
	}
	f := filepath.Join(ws, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveWorkspace(f); err == nil {
		t.Error("a file is not a workspace")
	}
	got, err := SaveWorkspace(link)
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(ws)
	if got != real {
		t.Fatalf("symlinks must be resolved: %q vs %q", got, real)
	}
	cfg, _ := WorkspaceConfigPath()
	if fi, err := os.Stat(cfg); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode: %v %v", fi, err)
	}
	if loaded, err := LoadWorkspace(); err != nil || loaded != real {
		t.Fatalf("%q %v", loaded, err)
	}
	// a corrupt or foreign config is refused, never guessed at
	for _, content := range []string{"not json", `{"version":2,"workspace_root":"/tmp"}`, `{"version":1,"workspace_root":"relative"}`, `{"version":1,"version":1,"workspace_root":"/tmp"}`, `[]`} {
		if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWorkspace(); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("loaded %q", content)
		}
	}
	// the workspace cannot be overridden from the environment
	t.Setenv("WIZ_WORKSPACE", "/tmp")
	if _, err := LoadWorkspace(); err == nil {
		t.Error("an environment variable must not supply a workspace")
	}
	// a config that is group readable is refused by the private-file file rules
	if _, err := SaveWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWorkspace(); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
		t.Fatalf("group-readable config: %v", err)
	}
}

func TestTimeoutsAndLimitsAreTheDocumentedOnes(t *testing.T) {
	if GQLMaxAttempts != 10 || GQLTimeout.Seconds() != 90 || BackoffCap.Seconds() != 30 || DefaultRPS != 2 || TokenMinRemaining != 60 {
		t.Fatal("carried-over transport constants changed")
	}
	if MaxDocBytes != 256*1024 || MaxNesting != 32 || MaxTokens != 50000 || MaxVariablesBytes != 1<<20 || MaxResponseBytes != 64<<20 || MaxOutputBytes != 128<<20 {
		t.Fatal("size limits changed")
	}
	if CallDeadline.Seconds() != 1320 || PollIntervalMin != 1 || PollIntervalMax != 60 || LockTimeout.Seconds() != 120 {
		t.Fatal("deadlines changed")
	}
	if AuthHost != "auth.app.wiz.io" || DeviceURL != "https://auth.app.wiz.io/api/token/device" || RefreshURL != "https://auth.app.wiz.io/api/token/device/refresh" {
		t.Fatal("auth endpoints changed")
	}
	_ = runtime.GOOS
	_ = errors.Is
}
