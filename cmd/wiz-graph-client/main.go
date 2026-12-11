// SPDX-License-Identifier: Apache-2.0

// Command wiz-graph-client is a read-only Wiz GraphQL client: a single static binary.
//
// Commands: login, query, the preset list commands (issues, vulns, accounts, ...), bridge, version, init --workspace.  No flag, option or environment variable
// accepts a token.  Only this package turns an error code into an exit status.
//
// Start-up: the binary refuses to run when GODEBUG or GOTRACEBACK is set, turns core dumps off, and recovers
// every panic into one sanitized INTERNAL line, never a stack trace.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/HanselGray/wiz-graph-client/internal/auth"
	"github.com/HanselGray/wiz-graph-client/internal/bridge"
	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/preset"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/securefs"
	"github.com/HanselGray/wiz-graph-client/internal/strictjson"
	"github.com/HanselGray/wiz-graph-client/internal/transport"
	"github.com/HanselGray/wiz-graph-client/internal/version"
	"github.com/HanselGray/wiz-graph-client/internal/yamlspec"
)

// hardening is the start-up check (GODEBUG, GOTRACEBACK, core dumps).  It is a variable only so that this package's own tests can inject a panic and
// prove that no stack trace or panic value is printed; nothing outside the package can set it.
var hardening = config.Hardening

func main() {
	// Not a control.  Measured by internal/config TestSetTracebackNoneCannotLowerTheDefaultLevel
	// on go1.27.4: debug.SetTraceback only RAISES the level, so with GOTRACEBACK unset this call does not remove the dump the
	// runtime prints for an unrecoverable fault.  It stays because it is harmless and would take effect if the runtime ever
	// lets it lower the level.  What the binary relies on instead: GOTRACEBACK refused, RLIMIT_CORE 0, recovered panics, no
	// production goroutines (internal/repocheck TestEveryGoStatementInProductionCodeIsAllowedAndRecovers), and the canary fault
	// test in internal/transport.
	debug.SetTraceback("none")
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main without the exit, so tests can drive it.  Every panic becomes INTERNAL.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) (status int) {
	isBridge := len(args) > 0 && args[0] == "bridge"
	h := &bridge.Handler{Stdin: stdin, Stdout: stdout, Stderr: stderr}
	defer func() {
		if r := recover(); r != nil { // no stack, no panic value: either could hold a token
			status = reportError(isBridge, h, stderr, wizerr.New(wizerr.Internal, "internal error"))
		}
	}()
	if err := hardening(); err != nil {
		return reportError(isBridge, h, stderr, err)
	}
	if len(args) == 0 {
		return finish(wizerr.New(wizerr.Usage, "no command given; commands: "+commandNames()+". run: wiz-graph-client help"), stderr)
	}
	if args[0] == "help" || isHelpFlag(args[0]) {
		return cmdHelp(args[1:], "", args[0] != "help", stdout, stderr)
	}
	if _, known := findCmd(args[0]); known && hasHelpFlag(args[1:]) {
		return cmdHelp(args[1:], args[0], true, stdout, stderr)
	}
	switch args[0] {
	case "version":
		return cmdVersion(stdout)
	case "bridge":
		return cmdBridge(args[1:], h, stdin)
	case "login":
		return finish(cmdLogin(args[1:], stdout, stderr), stderr)
	case "query":
		return finish(cmdQuery(args[1:], stdin, stdout, stderr), stderr)
	case "init":
		return finish(cmdInit(args[1:], stdout, stderr), stderr)
	}
	if preset.Find(args[0]) != nil {
		return finish(cmdPreset(args[0], args[1:], stdout, stderr), stderr)
	}
	return finish(wizerr.New(wizerr.Usage, "unknown command "+sanitize.String(args[0], 40)+"; commands: "+commandNames()+". run: wiz-graph-client help"), stderr)
}

func isHelpFlag(a string) bool { return a == "-h" || a == "--help" || a == "-help" }

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if isHelpFlag(a) {
			return true
		}
	}
	return false
}

// cmdHelp prints the help of name ("" means the overview, or the command named in args).  --json selects the JSON document.
func cmdHelp(args []string, name string, flagged bool, stdout, stderr io.Writer) int {
	got, asJSON, err := helpArgs(args)
	if err != nil {
		return finish(err, stderr)
	}
	if name == "" {
		name = got
	}
	if asJSON {
		doc, jerr := helpJSON(name)
		if jerr != nil {
			return finish(jerr, stderr)
		}
		_, _ = stdout.Write(doc)
		return 0
	}
	_, _ = io.WriteString(stdout, helpText(name))
	return 0
}

func reportError(isBridge bool, h *bridge.Handler, stderr io.Writer, err error) int {
	if isBridge {
		return h.Fail(err)
	}
	return finish(err, stderr)
}

// finish prints the one human line and returns the exit status (0 for nil).  The line holds the code, the message, the
// surfaced Wiz body flattened to one line (already sanitized and capped) and, for some codes, what to change.
func finish(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	e := wizerr.Of(err)
	if e == nil {
		e = wizerr.New(wizerr.Internal, "internal error")
	}
	line := "wiz-graph-client: " + string(e.Code) + ": " + sanitize.String(e.Message, messageLimit)
	if body, ok := e.Detail["body"].(string); ok && body != "" {
		line += " " + oneLine(body)
	}
	_, _ = io.WriteString(stderr, line+fixFor(e)+"\n")
	return wizerr.ExitStatus(e.Code)
}

// messageLimit caps a message; usage messages carry the correct synopsis and run longer than the default.
const messageLimit = 600

func cmdVersion(stdout io.Writer) int {
	in := version.Read()
	var b strings.Builder
	b.WriteString("wiz-graph-client " + sanitize.Short(in.Version) + "\n")
	b.WriteString("revision: " + sanitize.Short(in.Revision) + "\n")
	b.WriteString("modified: " + sanitize.Short(in.Modified) + "\n")
	b.WriteString("go: " + sanitize.Short(in.GoVersion) + " " + in.GoOS + "/" + in.GoArch + "\n")
	b.WriteString("cgo: " + sanitize.Short(in.CGOEnabled) + "\n")
	b.WriteString("protocol: " + strconv.Itoa(version.ProtocolVersion) + "\n")
	for _, m := range in.Modules {
		b.WriteString("module: " + sanitize.Short(m) + "\n")
	}
	_, _ = io.WriteString(stdout, b.String())
	return 0
}

func cmdBridge(args []string, h *bridge.Handler, stdin io.Reader) int {
	if len(args) == 0 {
		return h.Fail(wizerr.New(wizerr.Usage, "usage: wiz-graph-client bridge <gql|api-url|ensure-login|version>"))
	}
	if f, ok := stdin.(*os.File); ok {
		h.Interactive = isTerminal(f) && isTerminal(os.Stderr)
	}
	return h.Run(args[0])
}

func cmdLogin(args []string, stdout, stderr io.Writer) error {
	v, err := parseCmd("login", args)
	if err != nil {
		return err
	}
	a, err := auth.New(v.s("profile"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.CallDeadline)
	defer cancel()
	return a.Login(ctx, auth.LoginOptions{Out: stdout, PersistAPIURL: v.s("api-url")})
}

// parseCmd parses the flags of a command from the table and checks the required ones.
func parseCmd(name string, args []string) (*flagVals, error) {
	c, _ := findCmd(name)
	v, err := parseFlags(c, args)
	if err != nil {
		return nil, err
	}
	for _, f := range c.allFlags() {
		if f.Required && v.str[f.Name] != nil && *v.str[f.Name] == "" {
			return nil, usageErr(c, dash(f.Name)+" is required")
		}
	}
	return v, nil
}

// readInput reads a -f or --vars file or stdin for "-".
func readInput(path string, stdin io.Reader, max int64) ([]byte, error) {
	if path == "-" {
		data, err := strictjson.ReadAll(stdin, max)
		if err != nil {
			return nil, wizerr.New(wizerr.LimitExceeded, "stdin is larger than "+strconv.FormatInt(max, 10)+" bytes")
		}
		return data, nil
	}
	ws, err := config.LoadWorkspace()
	if err != nil {
		return nil, err
	}
	state, err := config.StateDir()
	if err != nil {
		return nil, err
	}
	return securefs.ReadInputFileExactRoot(path, ws+string(os.PathSeparator)+"reports", []string{state}, max)
}

func cmdQuery(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	v, err := parseCmd("query", args)
	if err != nil {
		return err
	}
	file, vars := v.s("f"), v.s("vars")
	if file == "-" && vars == "-" {
		c, _ := findCmd("query")
		return usageErr(c, "stdin can be used for only one of -f and --vars; put the variables in a file")
	}
	raw, err := readInput(file, stdin, config.MaxDocBytes)
	if err != nil {
		return err
	}
	// The file is GraphQL, or a YAML or JSON spec that carries the query (see internal/yamlspec).
	loaded, lerr := yamlspec.Load(raw)
	if lerr != nil {
		return specError(file, lerr)
	}
	doc, form := loaded.Doc, loaded.Form
	var variables json.RawMessage
	op := v.s("op")
	if form != "graphql" {
		c, _ := findCmd("query")
		if loaded.Variables != nil && vars != "" {
			return usageErr(c, "the file sets variables and --vars is given too; keep one")
		}
		if loaded.Operation != "" && op != "" {
			return usageErr(c, "the file sets operation and --op is given too; keep one")
		}
		variables = loaded.Variables
		if loaded.Operation != "" {
			op = loaded.Operation
		}
	}
	if vars != "" {
		vraw, verr := readInput(vars, stdin, config.MaxVariablesBytes)
		if verr != nil {
			return verr
		}
		if variables, verr = strictjson.Compact(vraw, config.MaxVariablesDepth); verr != nil {
			return wizerr.New(wizerr.Usage, "variables file is not strict JSON: "+sanitize.String(verr.Error(), 80)+". Fix the file; it must be one JSON object with no duplicate keys")
		}
	}
	var opName *string
	if op != "" {
		opName = &op
	}
	if v.b("check") {
		return printQueryCheck(doc, variables, opName, form, stdout)
	}
	a, err := auth.New(v.s("profile"))
	if err != nil {
		return err
	}
	limiter, err := transport.NewFileLimiter(a.Profile())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.CallDeadline)
	defer cancel()
	apiURL := v.s("api-url")
	apiFn := func() (string, error) { return a.ResolveAPIURL(apiURL) }
	data, err := transport.New(a, apiFn, limiter).Gql(ctx, doc, variables, opName)
	if err != nil {
		return err
	}
	// The cap applies to the ESCAPED data, as in the bridge: ASCIIJSON turns a two-byte character into six bytes, so a reply
	// under the response limit can be three times larger on stdout.  It is measured before anything is copied.
	if sanitize.ASCIIJSONLen(data) > config.MaxResponseBytes {
		return wizerr.New(wizerr.LimitExceeded, "response larger than "+strconv.Itoa(config.MaxResponseBytes)+" bytes once escaped; narrow the query")
	}
	// One pass makes the output: compact or indented, and pure ASCII, so no control character in a string reaches the terminal.  The data is
	// already valid JSON (the transport decoded it); AppendJSON refuses anything that would put a raw control or non-ASCII byte out.
	// Indenting adds two spaces per level to every line, so the output is bounded as well: nested arrays of 64 MiB would indent to far more.
	capacity := len(data) + 1
	if !v.b("compact") {
		capacity += len(data) / 2
	}
	out, jerr := sanitize.AppendJSON(make([]byte, 0, capacity), data, !v.b("compact"), config.MaxOutputBytes)
	if errors.Is(jerr, sanitize.ErrJSONTooLarge) {
		return wizerr.New(wizerr.LimitExceeded, "output larger than "+strconv.Itoa(config.MaxOutputBytes)+" bytes once indented; use --compact or narrow the query")
	}
	if jerr != nil {
		return wizerr.New(wizerr.HTTPError, "response data is not valid JSON").WithDetail("kind", "response")
	}
	return writeOut(stdout, append(out, '\n'))
}

// writeOut writes a result to stdout and turns a failed write (a full disk, a closed target) into an error with its own exit status,
// so a truncated result is never reported as success.
func writeOut(w io.Writer, b []byte) error {
	if _, err := w.Write(b); err != nil {
		return wizerr.New(wizerr.LocalFSRefused, "cannot write the output; is the disk full or the target closed?")
	}
	return nil
}

// specError words a refusal of a spec file as one USAGE line: the file name, then the position and the path, then the problem.
func specError(file string, err error) error {
	var se *yamlspec.Error
	if !errors.As(err, &se) {
		return wizerr.New(wizerr.Internal, "internal error")
	}
	name := "stdin"
	if file != "-" {
		name = sanitize.String(filepath.Base(file), 40)
	}
	if se.Limit {
		return wizerr.New(wizerr.LimitExceeded, "query: "+name+": "+se.Msg)
	}
	sep := ":"
	if se.Line == 0 {
		sep = ": "
	}
	return wizerr.New(wizerr.Usage, "query: "+name+sep+se.Error())
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	v, err := parseCmd("init", args)
	if err != nil {
		return err
	}
	resolved, err := config.SaveWorkspace(v.s("workspace"))
	if err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, "workspace root set to "+sanitize.String(resolved, 200)+"\n")
	return nil
}
