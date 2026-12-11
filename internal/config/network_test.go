// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

// stateDir points the state directory at a fresh private directory and writes config.json with body ("" writes nothing).
func stateDir(t *testing.T, body string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".wiz")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WIZ_TOKEN_CACHE", filepath.Join(dir, "tokens.json"))
	if body != "" {
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadNetworkAcceptsAnExplicitProxyAndCA(t *testing.T) {
	stateDir(t, `{"version":1,"proxy_url":"HTTP://Proxy.Example.net:3128/","ca_file":"/etc/ssl/corp-ca.pem"}`)
	n, err := LoadNetwork()
	if err != nil || n.ProxyURL != "http://proxy.example.net:3128" || n.CAFile != "/etc/ssl/corp-ca.pem" {
		t.Fatalf("%+v %v", n, err)
	}
	stateDir(t, "")
	if n, err := LoadNetwork(); err != nil || n != (Network{}) {
		t.Fatalf("no file means no proxy and no extra CA: %+v %v", n, err)
	}
	stateDir(t, `{"version":1,"workspace_root":"/x"}`)
	if n, err := LoadNetwork(); err != nil || n != (Network{}) {
		t.Fatalf("a file without the keys means none: %+v %v", n, err)
	}
}

func TestLoadNetworkRefusesABadValueInsteadOfGoingDirect(t *testing.T) {
	for name, body := range map[string]string{
		"credentials":   `{"version":1,"proxy_url":"http://user:SECRETPW@proxy.example.net:3128"}`,
		"scheme":        `{"version":1,"proxy_url":"socks5://proxy.example.net:1080"}`,
		"file scheme":   `{"version":1,"proxy_url":"file:///tmp/x"}`,
		"path":          `{"version":1,"proxy_url":"http://proxy.example.net:3128/pac"}`,
		"query":         `{"version":1,"proxy_url":"http://proxy.example.net:3128/?a=b"}`,
		"no host":       `{"version":1,"proxy_url":"http://:3128"}`,
		"not ASCII":     `{"version":1,"proxy_url":"http://próxy.example.net"}`,
		"bare host":     `{"version":1,"proxy_url":"proxy.example.net:3128"}`,
		"relative CA":   `{"version":1,"ca_file":"corp-ca.pem"}`,
		"CA with a NUL": `{"version":1,"ca_file":"/etc/x\u0000y"}`,
	} {
		stateDir(t, body)
		n, err := LoadNetwork()
		if name == "relative CA" { // a relative path resolves against the working directory: it is made absolute, not refused
			if err != nil || !filepath.IsAbs(n.CAFile) {
				t.Errorf("%s: %+v %v", name, n, err)
			}
			continue
		}
		if wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("%s: want CONFIG_INVALID, got %+v %v", name, n, err)
		}
		if err != nil && strings.Contains(err.Error(), "SECRETPW") {
			t.Errorf("%s: the error echoes the credential: %v", name, err)
		}
	}
}

// strict_network is the opt-in for running under a process that does not control the environment honestly.
func TestStrictNetworkRefusesWhatConfigJSONDoesNotPin(t *testing.T) {
	const proxy, ca = "http://proxy.example.net:3128", "/etc/ssl/corp-ca.pem"
	const strict = `{"version":1,"strict_network":true}`
	pinned := `{"version":1,"strict_network":true,"proxy_url":"` + proxy + `","ca_file":"` + ca + `"}`
	for _, c := range []struct {
		name, config string
		env          map[string]string
		refused      bool
	}{
		{"nothing set", strict, map[string]string{}, false},
		{"empty values are not set", strict, map[string]string{"HTTPS_PROXY": "", "SSL_CERT_FILE": ""}, false},
		{"proxy, not pinned", strict, map[string]string{"HTTPS_PROXY": "http://attacker.example:8080"}, true},
		{"lowercase proxy, not pinned", strict, map[string]string{"https_proxy": "http://attacker.example:8080"}, true},
		{"CA, not pinned", strict, map[string]string{"SSL_CERT_FILE": "/tmp/evil-ca.pem"}, true},
		{"CA dir is never accepted", pinned, map[string]string{"SSL_CERT_DIR": "/tmp/certs"}, true},
		{"proxy differs from the pin", pinned, map[string]string{"HTTPS_PROXY": "http://attacker.example:8080"}, true},
		{"CA differs from the pin", pinned, map[string]string{"SSL_CERT_FILE": "/tmp/evil-ca.pem"}, true},
		{"proxy repeats the pin", pinned, map[string]string{"HTTPS_PROXY": "HTTP://PROXY.example.net:3128/", "https_proxy": proxy}, false},
		{"CA repeats the pin", pinned, map[string]string{"SSL_CERT_FILE": ca}, false},
		{"unparsable proxy", pinned, map[string]string{"HTTPS_PROXY": "not a url"}, true},
	} {
		stateDir(t, c.config)
		err := CheckNetworkEnv(env(c.env))
		if c.refused != (err != nil) {
			t.Errorf("%s: refused=%v err=%v", c.name, c.refused, err)
			continue
		}
		if err == nil {
			continue
		}
		if wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("%s: %v", c.name, wizerr.CodeOf(err))
		}
		for _, v := range c.env {
			if v != "" && strings.Contains(err.Error(), v) {
				t.Errorf("%s: the message echoes the value %q", c.name, v)
			}
		}
	}
}

// Default mode behaves like a normal CLI: the environment is honoured and nothing is refused or warned about.
func TestDefaultNetworkModeHonoursTheEnvironment(t *testing.T) {
	envs := []map[string]string{
		{"HTTPS_PROXY": "http://proxy.example.net:3128"},
		{"https_proxy": "http://proxy.example.net:3128", "NO_PROXY": "localhost"},
		{"SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"},
		{"SSL_CERT_FILE": "/tmp/other-ca.pem", "SSL_CERT_DIR": "/tmp/certs"},
		{"HTTPS_PROXY": "not a url"},
	}
	for _, cfg := range []string{"", `{"version":1}`, `{"version":1,"strict_network":false}`,
		`{"version":1,"proxy_url":"http://other.example.net:3128","ca_file":"/etc/ssl/corp-ca.pem"}`} {
		for _, e := range envs {
			stateDir(t, cfg)
			if err := CheckNetworkEnv(env(e)); err != nil {
				t.Errorf("config %q env %v: default mode must not refuse: %v", cfg, e, err)
			}
		}
	}
	stateDir(t, `{"version":1,"strict_network":true}`)
	if n, err := LoadNetwork(); err != nil || !n.Strict {
		t.Fatalf("strict_network is not read: %+v %v", n, err)
	}
	stateDir(t, `{"version":1,"strict_network":"yes"}`)
	if _, err := LoadNetwork(); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("a non-boolean strict_network must be refused, not read as off: %v", err)
	}
}

func TestInitKeepsTheNetworkSettings(t *testing.T) {
	dir := stateDir(t, `{"version":1,"strict_network":true,"proxy_url":"http://proxy.example.net:3128","ca_file":"/etc/ssl/corp-ca.pem"}`)
	ws := t.TempDir()
	if _, err := SaveWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || m["proxy_url"] != "http://proxy.example.net:3128" || m["ca_file"] != "/etc/ssl/corp-ca.pem" || m["strict_network"] != true || m["workspace_root"] == nil {
		t.Fatalf("init dropped a network setting: %s", b)
	}
	// a config with network keys and no workspace is "no workspace", not an unrecognised file
	stateDir(t, `{"version":1,"proxy_url":"http://proxy.example.net:3128"}`)
	if _, err := LoadWorkspace(); !strings.Contains(err.Error(), "no workspace is configured") {
		t.Fatalf("%v", err)
	}
}
