// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/version"
)

// errHelp means the caller asked for help; run prints it and exits with status 0.
var errHelp = errors.New("help requested")

// fixHints is the one-line remedy for each error code.  The text help does not repeat it; the JSON help lists it and
// finish appends it to the codes where the message alone does not say what to change.
var fixHints = map[wizerr.Code]string{
	wizerr.Usage:            "correct the command line as the message says",
	wizerr.ReadOnlyRefused:  "send exactly one query operation: no mutation, no subscription, no second operation",
	wizerr.AuthRequired:     "run: wiz-graph-client login --api-url <url>",
	wizerr.GatewayBlock:     "get the Wiz host allowed on the network gateway, then retry",
	wizerr.HTTPError:        "read the HTTP status and body in the message; fix the field or filter it names",
	wizerr.GraphQLError:     "fix the field, argument or filter named in the error and resend",
	wizerr.RetryExhausted:   "wait, then retry; lower WIZ_RATE_LIMIT_RPS if Wiz answered 429",
	wizerr.RedirectBlocked:  "check --api-url; the client never follows a redirect",
	wizerr.ConfigInvalid:    "fix the named setting, flag or environment variable",
	wizerr.OutputExists:     "choose a path that does not exist",
	wizerr.LocalFSRefused:   "use a regular file under <workspace>/reports/ with no symlink in its path",
	wizerr.LimitExceeded:    "reduce the input or ask for fewer records",
	wizerr.Deadline:         "retry; ask for fewer records",
	wizerr.ProtocolMismatch: "send the bridge protocol version this binary reports",
	wizerr.Internal:         "retry once; report it if it repeats",
}

// fixSuffix is appended to an error line when the message does not already say what to change.
var fixSuffix = map[wizerr.Code]bool{
	wizerr.ReadOnlyRefused: true, wizerr.AuthRequired: true, wizerr.GraphQLError: true, wizerr.LocalFSRefused: true,
	wizerr.RetryExhausted: true, wizerr.Deadline: true, wizerr.LimitExceeded: true,
}

var envVars = [][2]string{
	{"WIZ_TOKEN_CACHE", "state directory holder: path of the default token cache, default ~/.wiz/tokens.json"},
	{"WIZ_PROFILE", "profile when --profile is absent"},
	{"WIZ_API_URL", "GraphQL endpoint when --api-url is absent"},
	{"WIZ_RATE_LIMIT_RPS", "requests per second across all processes, default 2, 0 turns the limiter off"},
}

// helpArgs reads the arguments of the help command and of a bare --help: an optional command name and --json.
func helpArgs(args []string) (name string, asJSON bool, err error) {
	for _, a := range args {
		switch a {
		case "--json", "-json":
			asJSON = true
		case "-h", "--help", "-help":
		default:
			if strings.HasPrefix(a, "-") || name != "" {
				return "", false, wizerr.New(wizerr.Usage, "help: unexpected argument "+sanitize.String(a, 40)+". usage: wiz-graph-client help [command] [--json]")
			}
			name = a
		}
	}
	if name != "" {
		if _, ok := findCmd(name); !ok {
			return "", false, wizerr.New(wizerr.Usage, "help: unknown command "+sanitize.String(name, 40)+"; commands: "+commandNames())
		}
	}
	return name, asJSON, nil
}

func commandNames() string {
	var n []string
	for _, c := range commands {
		n = append(n, c.Name)
	}
	return strings.Join(n, " ")
}

// helpText renders the overview (name == "") or one command.
func helpText(name string) string {
	var b strings.Builder
	if name == "" {
		b.WriteString("wiz-graph-client: read-only Wiz GraphQL client. stdout is data; stderr is one line: wiz-graph-client: CODE: message.\n")
		b.WriteString("usage: wiz-graph-client <command> [flags]. Flags of one command: help <command>. Everything as JSON: help --json.\n")
		for _, c := range commands {
			b.WriteString(c.Name)
			if c.Args != "" {
				b.WriteString(" " + c.Args)
			}
			for _, f := range c.allFlags() {
				if f.Required {
					b.WriteString(" " + flagUse(f))
				}
			}
			b.WriteString("  " + c.Summary + "\n")
		}
		for _, g := range sortedGroups() {
			b.WriteString("shared flags (" + g + "):")
			for _, f := range flagGroups[g] {
				b.WriteString(" " + flagUse(f))
			}
			b.WriteString("\n")
		}
		return b.String()
	}
	c, _ := findCmd(name)
	b.WriteString(c.synopsis() + "\n" + c.Summary + "\n")
	for _, f := range c.allFlags() {
		b.WriteString(flagUse(f) + "  ")
		if f.Required {
			b.WriteString("required. ")
		}
		b.WriteString(f.Desc)
		if len(f.Enum) > 0 {
			b.WriteString("; one of " + strings.Join(f.Enum, "|"))
		}
		if f.Default != "" {
			b.WriteString("; default " + f.Default)
		}
		b.WriteString("\n")
	}
	if len(c.Fields) > 0 {
		b.WriteString("fields:")
		for _, f := range c.Fields {
			b.WriteString(" " + f.Name)
			if f.Default {
				b.WriteString("*")
			}
		}
		b.WriteString(" (* = default)\n")
	}
	return b.String()
}

func sortedGroups() []string {
	var g []string
	for k := range flagGroups {
		g = append(g, k)
	}
	sort.Strings(g)
	return g
}

type helpFlagJSON struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Default  string   `json:"default,omitempty"`
	Enum     []string `json:"enum,omitempty"`
	Required bool     `json:"required,omitempty"`
	Desc     string   `json:"desc"`
}

type helpFieldJSON struct {
	Name    string `json:"name"`
	Default bool   `json:"default,omitempty"`
	Desc    string `json:"desc,omitempty"`
}

type helpCmdJSON struct {
	Name    string          `json:"name"`
	Summary string          `json:"summary"`
	Args    string          `json:"args,omitempty"`
	Groups  []string        `json:"groups,omitempty"`
	Flags   []helpFlagJSON  `json:"flags,omitempty"`
	Fields  []helpFieldJSON `json:"fields,omitempty"`
}

type helpExitJSON struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Fix    string `json:"fix"`
}

type helpDocJSON struct {
	Tool       string                    `json:"tool"`
	Version    string                    `json:"version"`
	Protocol   int                       `json:"protocol"`
	FlagSyntax string                    `json:"flag_syntax"`
	Commands   []helpCmdJSON             `json:"commands"`
	Groups     map[string][]helpFlagJSON `json:"flag_groups"`
	Input      []string                  `json:"input"`
	Output     []string                  `json:"output"`
	Errors     string                    `json:"errors"`
	ExitCodes  []helpExitJSON            `json:"exit_codes"`
	Env        map[string]string         `json:"env"`
}

func flagJSON(fs []flagSpec) []helpFlagJSON {
	var out []helpFlagJSON
	for _, f := range fs {
		out = append(out, helpFlagJSON{Name: f.Name, Type: f.Type, Default: f.Default, Enum: f.Enum, Required: f.Required, Desc: f.Desc})
	}
	return out
}

// helpJSON is the machine-readable help: one JSON line, ASCII only.  name == "" lists every command.
func helpJSON(name string) ([]byte, error) {
	doc := helpDocJSON{
		Tool: "wiz-graph-client", Version: version.Version, Protocol: version.ProtocolVersion,
		FlagSyntax: "-name value, --name value or --name=value; bool flags take no value; csv flags take a,b,c; repeat flags may be given many times",
		Groups:     map[string][]helpFlagJSON{},
		Input:      inputFormats,
		Output:     outputFormats,
		Errors:     "stderr, one line: wiz-graph-client: CODE: message. The exit status is the status of CODE in exit_codes. A line with CODE NOTE is not an error: the exit status stays 0 and it says why a list is short.",
		Env:        map[string]string{},
	}
	for _, c := range commands {
		if name != "" && c.Name != name {
			continue
		}
		hc := helpCmdJSON{Name: c.Name, Summary: c.Summary, Args: c.Args, Groups: c.Groups, Flags: flagJSON(c.Flags)}
		for _, f := range c.Fields {
			hc.Fields = append(hc.Fields, helpFieldJSON(f))
		}
		doc.Commands = append(doc.Commands, hc)
	}
	for g, fs := range flagGroups {
		doc.Groups[g] = flagJSON(fs)
	}
	for _, c := range wizerr.Codes() {
		doc.ExitCodes = append(doc.ExitCodes, helpExitJSON{Status: wizerr.ExitStatus(c), Code: string(c), Fix: fixHints[c]})
	}
	for _, kv := range envVars {
		doc.Env[kv[0]] = kv[1]
	}
	b, err := sanitize.Marshal(doc)
	if err != nil {
		return nil, wizerr.New(wizerr.Internal, "internal error")
	}
	return append(b, '\n'), nil
}

var inputFormats = []string{
	"query -f: GraphQL text, a single query operation; or a spec in KYAML, YAML or JSON: query (a string or a list of lines), variables, operation; a file must sit under <workspace>/reports/; - reads stdin",
	"query --vars: a strict JSON object (no duplicate keys)",
}

var outputFormats = []string{
	"query: indented JSON of the data object; --compact prints one line",
}

// fixFor is the " Fix: ..." suffix for an error line, or "".
func fixFor(e *wizerr.Error) string {
	if !fixSuffix[e.Code] || strings.Contains(e.Message, "run: ") {
		return ""
	}
	return " Fix: " + fixHints[e.Code] + "."
}

// oneLine collapses a surfaced body (already sanitized) to a single line.
func oneLine(body string) string {
	var cb bytes.Buffer
	if json.Valid([]byte(body)) && json.Compact(&cb, []byte(body)) == nil {
		return cb.String()
	}
	var b strings.Builder
	space := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '\n' || c == '\r' || c == ' ' || c == '\t' {
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}
