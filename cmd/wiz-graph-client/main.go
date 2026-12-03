// Command wiz-graph-client is the Wiz GraphQL client: a single static binary.
//
// Phase 1 commands: login, query, bridge, version, init --workspace.  No flag, option or environment variable
// accepts a token.  Only this package turns an error code into an exit status (3.2).
//
// Start-up: the binary refuses to run when GODEBUG or GOTRACEBACK is set, turns core dumps off, and recovers
// every panic into one sanitized INTERNAL line, never a stack trace.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/HanselGray/wiz-graph-ql-client/internal/auth"
	"github.com/HanselGray/wiz-graph-ql-client/internal/bridge"
	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-ql-client/internal/securefs"
	"github.com/HanselGray/wiz-graph-ql-client/internal/strictjson"
	"github.com/HanselGray/wiz-graph-ql-client/internal/transport"
	"github.com/HanselGray/wiz-graph-ql-client/internal/version"
)

const usageText = `usage: wiz-graph-client <command> [options]

commands:
  login  [--profile p] [--api-url url]       device-code login (browser SSO)
  query  [-f file|-] [--vars file] [--op name] [--profile p] [--api-url url]
                                              one read-only GraphQL query; JSON on stdout
  init   --workspace <absolute path>          set the workspace root once
  bridge <gql|api-url|ensure-login|version|install>
                                              the old Python bridge protocol (JSON on stdin and stdout)
  version                                     build identity
`

// hardening is the start-up check of the control.  It is a variable only so that this package's own tests can inject a panic and
// prove that no stack trace or panic value is printed; nothing outside the package can set it.
var hardening = config.Hardening

func main() {
	// Not a control.  Measured by internal/config TestSetTracebackNoneCannotLowerTheDefaultLevel
	// on go1.27.4: debug.SetTraceback only RAISES the level, so with GOTRACEBACK unset this call does not remove the dump the
	// runtime prints for an unrecoverable fault.  It stays because it is harmless and would take effect if the runtime ever
	// lets it lower the level.  What the control relies on instead: GOTRACEBACK refused, RLIMIT_CORE 0, recovered panics, no
	// production goroutines (internal/repocheck TestEveryGoStatementInProductionCodeIsAllowedAndRecovers), and the canary fault
	// test in internal/transport.
	debug.SetTraceback("none")
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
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
		_, _ = io.WriteString(stderr, usageText)
		return wizerr.ExitStatus(wizerr.Usage)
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
	case "-h", "--help", "help":
		_, _ = io.WriteString(stdout, usageText)
		return 0
	}
	_, _ = io.WriteString(stderr, "wiz-graph-client: USAGE: unknown command "+sanitize.String(args[0], 40)+"\n"+usageText)
	return wizerr.ExitStatus(wizerr.Usage)
}

func reportError(isBridge bool, h *bridge.Handler, stderr io.Writer, err error) int {
	if isBridge {
		return h.Fail(err)
	}
	return finish(err, stderr)
}

// finish prints the one human line and returns the exit status (0 for nil).
func finish(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	e := wizerr.Of(err)
	if e == nil {
		e = wizerr.New(wizerr.Internal, "internal error")
	}
	_, _ = io.WriteString(stderr, "wiz-graph-client: "+string(e.Code)+": "+sanitize.String(e.Message, sanitize.DefaultLimit)+"\n")
	if body, ok := e.Detail["body"].(string); ok && body != "" {
		_, _ = io.WriteString(stderr, body+"\n") // already sanitized and capped
	}
	return wizerr.ExitStatus(e.Code)
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	_ = stderr
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return wizerr.New(wizerr.Usage, "bad arguments: "+sanitize.String(err.Error(), 120))
	}
	if fs.NArg() > 0 {
		return wizerr.New(wizerr.Usage, "unexpected argument: "+sanitize.String(fs.Arg(0), 60))
	}
	return nil
}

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
		return h.Fail(wizerr.New(wizerr.Usage, "usage: wiz-graph-client bridge <gql|api-url|ensure-login|version|install>"))
	}
	if f, ok := stdin.(*os.File); ok {
		h.Interactive = isTerminal(f) && isTerminal(os.Stderr)
	}
	return h.Run(args[0], args[1:])
}

func cmdLogin(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("login", stderr)
	profile := fs.String("profile", "", "profile name")
	apiURL := fs.String("api-url", "", "GraphQL endpoint to remember")
	if err := parse(fs, args); err != nil {
		return err
	}
	a, err := auth.New(*profile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.CallDeadline)
	defer cancel()
	return a.Login(ctx, auth.LoginOptions{Out: stdout, PersistAPIURL: *apiURL})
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
	fs := newFlags("query", stderr)
	file := fs.String("f", "", "query file under <workspace>/reports/, or - for stdin")
	vars := fs.String("vars", "", "variables JSON file under <workspace>/reports/")
	op := fs.String("op", "", "operation name")
	profile := fs.String("profile", "", "profile name")
	apiURL := fs.String("api-url", "", "GraphQL endpoint")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return wizerr.New(wizerr.Usage, "usage: wiz-graph-client query -f <file|-> [--vars file]")
	}
	if *file == "-" && *vars == "-" {
		return wizerr.New(wizerr.Usage, "stdin can be used for only one of -f and --vars")
	}
	doc, err := readInput(*file, stdin, config.MaxDocBytes)
	if err != nil {
		return err
	}
	var variables json.RawMessage
	if *vars != "" {
		raw, verr := readInput(*vars, stdin, config.MaxVariablesBytes)
		if verr != nil {
			return verr
		}
		if variables, verr = strictjson.Compact(raw, config.MaxVariablesDepth); verr != nil {
			return wizerr.New(wizerr.Usage, "variables file is not strict JSON: "+sanitize.String(verr.Error(), 80))
		}
	}
	var opName *string
	if *op != "" {
		opName = op
	}
	a, err := auth.New(*profile)
	if err != nil {
		return err
	}
	limiter, err := transport.NewFileLimiter(a.Profile())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.CallDeadline)
	defer cancel()
	apiFn := func() (string, error) { return a.ResolveAPIURL(*apiURL) }
	data, err := transport.New(a, apiFn, limiter).Gql(ctx, string(doc), variables, opName)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if ierr := json.Indent(&buf, data, "", "  "); ierr != nil {
		return wizerr.New(wizerr.HTTPError, "response data is not valid JSON").WithDetail("kind", "response")
	}
	// the data may carry control characters inside strings; the output is ASCII JSON, so none reach the terminal.
	_, _ = stdout.Write(append(sanitize.ASCIIJSON(buf.Bytes()), '\n'))
	return nil
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("init", stderr)
	ws := fs.String("workspace", "", "absolute path of the workspace root")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *ws == "" {
		return wizerr.New(wizerr.Usage, "usage: wiz-graph-client init --workspace <absolute path>")
	}
	resolved, err := config.SaveWorkspace(*ws)
	if err != nil {
		return err
	}
	_, _ = io.WriteString(stdout, "workspace root set to "+sanitize.String(resolved, 200)+"\n")
	return nil
}
