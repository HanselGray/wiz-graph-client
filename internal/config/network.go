// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/url"
	"strings"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

// Network settings.  By default the client behaves like any Go CLI: HTTPS_PROXY, https_proxy and NO_PROXY choose the proxy and
// SSL_CERT_FILE and SSL_CERT_DIR add trust roots.  All keys are optional and live in config.json in the private state directory
// (mode 0600, owned by the user):
//
//	"proxy_url":      "http://proxy.example.net:3128"   http or https, host and optional port, no credentials, no path; wins over the environment
//	"ca_file":        "/etc/ssl/corp-ca.pem"            PEM bundle added to the system roots; verification stays on
//	"strict_network": true                              proxy and CA only from this file; the environment variables are refused
//
// strict_network is set only here, not by a flag or a variable: the threat it answers is whoever controls the environment, who could
// name a TLS-terminating proxy through HTTPS_PROXY plus SSL_CERT_FILE and read the bearer and refresh tokens.  In strict mode
// CheckNetworkEnv refuses those variables unless they repeat the pinned values; a repeated SSL_CERT_FILE is read by the Go runtime as
// usual, so it names the same file that ca_file names and adds nothing.
const (
	maxCABytes  = 1 << 20
	maxProxyLen = 512
)

// Network is the validated network section of config.json.  The zero value means the proxy and trust store the environment gives a
// Go program by default.
type Network struct {
	ProxyURL string // normalized scheme://host[:port], or ""
	CAFile   string // absolute path, or ""
	Strict   bool   // proxy and CA only from config.json; the environment is not trusted
}

// MaxCABytes is the largest CA bundle that is read.
const MaxCABytes = maxCABytes

// normalizeProxy returns scheme://host[:port] for a proxy URL, or an error that does not echo the value (it may hold credentials).
func normalizeProxy(raw string) (string, error) {
	bad := func(why string) (string, error) {
		return "", wizerr.New(wizerr.ConfigInvalid, "proxy_url rejected: "+why+"; use http://host[:port] or https://host[:port]")
	}
	if raw == "" || len(raw) > maxProxyLen || !isASCII(raw) {
		return bad("empty, not ASCII text, or too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return bad("not a URL")
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme != "http" && scheme != "https":
		return bad("scheme must be http or https")
	case u.User != nil:
		return bad("credentials in the URL are not accepted")
	case u.Hostname() == "" || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || (u.Path != "" && u.Path != "/"):
		return bad("it must be only a host and an optional port")
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func normalizeCAPath(raw string) (string, error) {
	if raw == "" || len(raw) > 1024 || !isASCII(raw) || strings.ContainsAny(raw, "\x00\r\n") {
		return "", wizerr.New(wizerr.ConfigInvalid, "ca_file rejected: empty, not ASCII text, or too long")
	}
	return expandHome(raw)
}

// LoadNetwork reads the network section of config.json.  A missing file or missing keys give the zero value; a bad value is a hard
// error, so a mistyped proxy never falls back to a direct connection.
func LoadNetwork() (Network, error) {
	wf, found, err := readConfig()
	if err != nil || !found {
		return Network{}, err
	}
	n := Network{Strict: wf.Strict}
	if wf.ProxyURL != "" {
		if n.ProxyURL, err = normalizeProxy(wf.ProxyURL); err != nil {
			return Network{}, err
		}
	}
	if wf.CAFile != "" {
		if n.CAFile, err = normalizeCAPath(wf.CAFile); err != nil {
			return Network{}, err
		}
	}
	return n, nil
}

// netEnvPinned are the variables that may repeat the config.json values; netEnvRefused have no config.json counterpart.
var (
	netEnvProxy   = []string{"HTTPS_PROXY", "https_proxy"}
	netEnvCA      = "SSL_CERT_FILE"
	netEnvRefused = "SSL_CERT_DIR"
)

// CheckNetworkEnv applies only when config.json sets strict_network: true; otherwise it returns nil and the environment is honoured.
// In strict mode it refuses to run when HTTPS_PROXY, https_proxy, SSL_CERT_FILE or SSL_CERT_DIR is set to a value that config.json does
// not pin.  A value equal to proxy_url or ca_file passes (a corporate shell often exports them); SSL_CERT_DIR has no config.json
// counterpart and always refuses.  The message never echoes the value.  getenv is os.Getenv in production.
func CheckNetworkEnv(getenv func(string) string) error {
	var set []string
	for _, name := range append(append([]string{}, netEnvProxy...), netEnvCA, netEnvRefused) {
		if getenv(name) != "" {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return nil
	}
	refuse := func(name, fix string) error {
		return wizerr.New(wizerr.ConfigInvalid, name+" is set and \"strict_network\" in config.json does not trust the environment with Wiz credentials; refusing to run. "+fix)
	}
	n, err := LoadNetwork()
	if err != nil {
		return err
	}
	if !n.Strict {
		return nil
	}
	for _, name := range set {
		switch name {
		case netEnvRefused:
			return refuse(name, "Unset it; use \"ca_file\" in config.json to add a CA bundle")
		case netEnvCA:
			want, err := normalizeCAPath(getenv(name))
			if n.CAFile == "" || err != nil || want != n.CAFile {
				return refuse(name, "Unset it, or put the same path in \"ca_file\" in config.json")
			}
		default:
			want, err := normalizeProxy(getenv(name))
			if n.ProxyURL == "" || err != nil || want != n.ProxyURL {
				return refuse(name, "Unset it, or put the same proxy in \"proxy_url\" in config.json")
			}
		}
	}
	return nil
}
