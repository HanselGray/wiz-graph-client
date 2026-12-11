// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modPath = "github.com/HanselGray/wiz-graph-client"

type pkgInfo struct {
	ImportPath string
	Name       string
	Imports    []string
	Dir        string
}

func listPackages(t *testing.T) []pkgInfo {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(goList(t, "-json", "./...")))
	var out []pkgInfo
	for dec.More() {
		var p pkgInfo
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func isStdlib(path string) bool {
	first := strings.SplitN(path, "/", 2)[0]
	return !strings.Contains(first, ".")
}

var bannedStd = map[string]bool{
	"unsafe": true, "plugin": true, "os/exec": true, "text/template": true, "html/template": true, "net/http/httputil": true,
	"C": true, "log": true, "log/slog": true, "net/http/pprof": true, "expvar": true, "runtime/pprof": true, "runtime/trace": true,
	"net/rpc": true, "go/build": true,
}

// bannedTransitive may not be linked into the binary at all, whoever imports it.  log and log/slog are banned only
// as DIRECT imports of our code: net/http and gqlparser use them internally.
var bannedTransitive = map[string]bool{
	"plugin": true, "os/exec": true, "text/template": true, "html/template": true, "net/http/httputil": true, "C": true,
	"net/http/pprof": true, "expvar": true,
}

var gateExtra = map[string]bool{
	"github.com/vektah/gqlparser/v2/ast": true, "github.com/vektah/gqlparser/v2/gqlerror": true,
	"github.com/vektah/gqlparser/v2/lexer": true, "github.com/vektah/gqlparser/v2/parser": true,
}

// The per-package import allowlist.
func TestR5PerPackageImportAllowlist(t *testing.T) {
	pkgs := listPackages(t)
	if len(pkgs) < 14 {
		t.Fatalf("only %d packages found", len(pkgs))
	}
	exempt := map[string]bool{ // not part of the wiz-graph-client binary: test support and the repository-level controls
		modPath + "/internal/testutil": true, modPath + "/internal/repocheck": true, modPath + "/tools/repocheck": true,
	}
	for _, p := range pkgs {
		if exempt[p.ImportPath] {
			for _, imp := range p.Imports {
				if !isStdlib(imp) && !strings.HasPrefix(imp, modPath) {
					t.Errorf("%s imports %s", p.ImportPath, imp)
				}
			}
			continue
		}
		for _, imp := range p.Imports {
			switch {
			case bannedStd[imp]:
				t.Errorf("%s imports banned package %s", p.ImportPath, imp)
			case isStdlib(imp):
			case imp == modPath+"/internal/testutil" || imp == modPath+"/internal/repocheck":
				t.Errorf("%s imports test or repository tooling %s", p.ImportPath, imp)
			case strings.HasPrefix(imp, modPath+"/internal/") || imp == modPath+"/security":
			case p.ImportPath == modPath+"/internal/gate" && gateExtra[imp]:
			case p.ImportPath == modPath+"/internal/yamlspec" && imp == "go.yaml.in/yaml/v3":
			default:
				t.Errorf("%s imports %s, which is outside the allowlist", p.ImportPath, imp)
			}
		}
		if strings.Contains(strings.Join(p.Imports, " "), "go.yaml.in") && p.ImportPath != modPath+"/internal/yamlspec" {
			t.Errorf("%s imports yaml: only internal/yamlspec may", p.ImportPath)
		}
	}
	// the gate must not import validator, formatter or the root gqlparser package (ADV C2)
	for _, p := range pkgs {
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, "github.com/vektah/gqlparser") && p.ImportPath != modPath+"/internal/gate" {
				t.Errorf("%s imports gqlparser: only internal/gate may", p.ImportPath)
			}
			if imp == "github.com/vektah/gqlparser/v2" || strings.HasSuffix(imp, "/validator") || strings.HasSuffix(imp, "/formatter") {
				t.Errorf("%s imports %s", p.ImportPath, imp)
			}
		}
	}
	// only netio (the sink) and transport (http.ParseTime, status text) use net/http; nobody else touches the network
	for _, p := range pkgs {
		for _, imp := range p.Imports {
			if (imp == "net/http" || imp == "net" || imp == "crypto/tls") && !strings.HasSuffix(p.ImportPath, "/internal/netio") &&
				!strings.HasSuffix(p.ImportPath, "/internal/transport") && !exempt[p.ImportPath] {
				t.Errorf("%s imports %s: network code belongs in internal/netio", p.ImportPath, imp)
			}
		}
	}
}

// The compiled non-stdlib set is exactly the documented one, and nothing banned is in the binary.
func TestR5CompiledDependencySetOfTheBinary(t *testing.T) {
	deps := strings.Fields(goList(t, "-deps", "./cmd/wiz-graph-client"))
	var external, banned, own []string
	for _, d := range deps {
		switch {
		case strings.HasPrefix(d, modPath):
			own = append(own, strings.TrimPrefix(d, modPath))
		case !isStdlib(d):
			external = append(external, d)
		case bannedTransitive[d]:
			banned = append(banned, d)
		}
	}
	sort.Strings(external)
	want := []string{"github.com/vektah/gqlparser/v2/ast", "github.com/vektah/gqlparser/v2/gqlerror", "github.com/vektah/gqlparser/v2/lexer", "github.com/vektah/gqlparser/v2/parser", "go.yaml.in/yaml/v3"}
	if strings.Join(external, " ") != strings.Join(want, " ") {
		t.Fatalf("non-stdlib packages in the binary: %v", external)
	}
	if len(banned) > 0 {
		t.Fatalf("banned packages in the binary: %v", banned)
	}
	for _, o := range own {
		if strings.Contains(o, "testutil") || strings.Contains(o, "repocheck") {
			t.Errorf("test or tooling package in the binary: %s", o)
		}
	}
	for _, d := range deps {
		if d == "net/http/httputil" || d == "os/exec" || d == "plugin" || d == "text/template" || d == "html/template" || d == "C" {
			t.Errorf("%s is linked into the binary", d)
		}
	}
}

// ---- AST rules --------------------------------------------------------------------------------------------
type srcFile struct {
	fset *token.FileSet // the set that parsed ast, for positions
	path string         // repository-relative, slash form
	pkg  string         // directory
	ast  *ast.File
	raw  string
}

func sources(t *testing.T) []srcFile {
	t.Helper()
	var out []srcFile
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal", "security"} {
		_ = filepath.WalkDir(filepath.Join(root(), dir), func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root(), p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/testutil/") || strings.HasPrefix(rel, "internal/repocheck/") {
				return nil
			}
			raw, _ := os.ReadFile(p)
			f, perr := parser.ParseFile(fset, p, raw, parser.ParseComments)
			if perr != nil {
				t.Fatal(perr)
			}
			out = append(out, srcFile{fset, rel, filepath.ToSlash(filepath.Dir(rel)), f, string(raw)})
			return nil
		})
	}
	if len(out) < 15 {
		t.Fatalf("only %d source files scanned", len(out))
	}
	return out
}

func selector(n ast.Node) (string, string, bool) {
	s, ok := n.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	id, ok := s.X.(*ast.Ident)
	if !ok {
		return "", s.Sel.Name, true
	}
	return id.Name, s.Sel.Name, true
}

func TestBannedConstructsDoNotAppear(t *testing.T) {
	bannedSel := map[string]string{
		"http.DefaultClient": "use the network only through internal/netio", "http.DefaultTransport": "use the network only through internal/netio", "http.Get": "use the network only through internal/netio", "http.Post": "use the network only through internal/netio", "http.PostForm": "use the network only through internal/netio",
		"http.Head": "use the network only through internal/netio", "http.NewRequest": "use NewRequestWithContext", "http.DefaultServeMux": "use the network only through internal/netio", "http.ListenAndServe": "use the network only through internal/netio",
		"os.Setenv": "the binary does not touch or list its environment", "os.Unsetenv": "the binary does not touch or list its environment", "os.Environ": "the binary does not touch or list its environment", "os.ExpandEnv": "the binary does not touch or list its environment", "os.Expand": "the binary does not touch or list its environment",
		"strings.NewReplacer": "no dynamic dispatch, process spawning or text replacement", "reflect.ValueOf": "no dynamic dispatch, process spawning or text replacement", "reflect.TypeOf": "no dynamic dispatch, process spawning or text replacement", "debug.PrintStack": "no stack dumps", "debug.Stack": "no stack dumps",
		"runtime.Stack": "no stack dumps", "runtime.Caller": "no stack dumps", "debug.SetTraceback": "no stack dumps", "os.Exit": "exit statuses are set only in cmd/wiz-graph-client", "syscall.Exec": "no dynamic dispatch, process spawning or text replacement", "syscall.ForkExec": "no dynamic dispatch, process spawning or text replacement",
		"syscall.StartProcess": "no dynamic dispatch, process spawning or text replacement", "os.StartProcess": "no dynamic dispatch, process spawning or text replacement", "os.Chmod": "files are handled only by internal/securefs", "os.Chown": "files are handled only by internal/securefs", "os.Lchown": "files are handled only by internal/securefs",
		"os.WriteFile": "files are handled only by internal/securefs", "os.Create": "files are handled only by internal/securefs", "os.OpenFile": "files are handled only by internal/securefs", "os.ReadFile": "files are handled only by internal/securefs", "os.MkdirAll": "files are handled only by internal/securefs", "os.Mkdir": "files are handled only by internal/securefs",
		"os.Rename": "files are handled only by internal/securefs", "os.Open": "files are handled only by internal/securefs", "ioutil.ReadFile": "files are handled only by internal/securefs", "ioutil.WriteFile": "files are handled only by internal/securefs",
	}
	allowedSel := map[string]map[string]bool{ // a rule is waived only where it is the designed place
		"os.Exit":            {"cmd/wiz-graph-client/main.go": true},
		"os.OpenFile":        {"internal/securefs/securefs.go": true}, // the verified-directory open (O_NOFOLLOW|O_DIRECTORY)
		"os.MkdirAll":        {"internal/securefs/securefs.go": true}, // creating the private directory 0700
		"os.Mkdir":           {},
		"os.Chmod":           {},
		"os.Create":          {},
		"os.WriteFile":       {},
		"os.ReadFile":        {},
		"os.Open":            {},
		"os.Rename":          {},
		"runtime.Caller":     {},
		"reflect.TypeOf":     {},
		"reflect.ValueOf":    {},
		"debug.SetTraceback": {"cmd/wiz-graph-client/main.go": true},
	}
	bannedIdent := map[string]string{"InsecureSkipVerify": "use the network only through internal/netio", "MethodByName": "no dynamic dispatch, process spawning or text replacement", "FieldByName": "no dynamic dispatch, process spawning or text replacement", "Linkname": "no dynamic dispatch, process spawning or text replacement"}
	noFmtFormat := map[string]bool{"Sprintf": true, "Sprint": true, "Sprintln": true, "Errorf": true, "Fprintf": true, "Fprint": true, "Fprintln": true, "Printf": true, "Println": true, "Print": true}
	gateBanned := map[string]bool{"strings.Builder": true, "bytes.Buffer": true, "strings.Replace": true, "strings.ReplaceAll": true, "bytes.Replace": true, "bytes.ReplaceAll": true}

	for _, f := range sources(t) {
		if strings.Contains(f.raw, "go:linkname") {
			t.Errorf("%s: //go:linkname", f.path)
		}
		if strings.Contains(f.raw, "go:generate") || strings.Contains(f.raw, "go:cgo") {
			t.Errorf("%s: go:generate / cgo directive", f.path)
		}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			if x, sel, ok := selector(n); ok && x != "" {
				key := x + "." + sel
				if rule, bad := bannedSel[key]; bad {
					if !allowedSel[key][f.path] && rule != "" {
						t.Errorf("%s: %s is banned (%s)", f.path, key, rule)
					}
				}
				if x == "fmt" && noFmtFormat[sel] {
					t.Errorf("%s: fmt.%s: messages are built with concatenation and sanitize; fmt-family formatting is banned in the binary", f.path, sel)
				}
				if f.pkg == "internal/gate" && gateBanned[key] {
					t.Errorf("%s: %s builds text in the gate", f.path, key)
				}
			}
			if id, ok := n.(*ast.Ident); ok {
				if rule, bad := bannedIdent[id.Name]; bad {
					t.Errorf("%s: identifier %s is banned (%s)", f.path, id.Name, rule)
				}
			}
			if c, ok := n.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "panic" {
					t.Errorf("%s: explicit panic() in non-test code (panics are recovered, not raised)", f.path)
				}
			}
			return true
		})
	}
}

// The only http.Client and http.Transport are in internal/netio; every request is a POST built with a context.
func TestHTTPClientsAndRequestsOnlyInNetio(t *testing.T) {
	sawPost := false
	for _, f := range sources(t) {
		ast.Inspect(f.ast, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if _, sel, ok := selector(x.Type); ok && (sel == "Client" || sel == "Transport") {
					if id, _, _ := selector(x.Type); id == "http" && f.path != "internal/netio/netio.go" {
						t.Errorf("%s: http.%s outside internal/netio", f.path, sel)
					}
				}
			case *ast.CallExpr:
				if _, sel, ok := selector(x.Fun); ok && sel == "NewRequestWithContext" {
					if f.path != "internal/netio/netio.go" {
						t.Errorf("%s: a request is built outside internal/netio", f.path)
					}
					if len(x.Args) < 2 {
						t.Errorf("%s: malformed NewRequestWithContext", f.path)
						return true
					}
					if id, sel, ok := selector(x.Args[1]); !ok || id != "http" || sel != "MethodPost" {
						t.Errorf("%s: a request method other than http.MethodPost", f.path)
					} else {
						sawPost = true
					}
				}
			}
			return true
		})
	}
	if !sawPost {
		t.Fatal("no POST request construction found; the rule scanned nothing")
	}
	// the redirect policy and the TLS floor are present in the source
	raw, _ := os.ReadFile(filepath.Join(root(), "internal/netio/netio.go"))
	for _, need := range []string{"http.ErrUseLastResponse", "tls.VersionTLS12", "http.ProxyURL", "CheckRedirect"} {
		if !strings.Contains(string(raw), need) {
			t.Errorf("netio.go lacks %s", need)
		}
	}
	// the environment proxy is only used when strict_network is off (an environment-chosen proxy and CA read the bearer token)
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.Contains(line, "http.ProxyFromEnvironment") && !strings.HasPrefix(strings.TrimSpace(line), "//") && (i == 0 || !strings.Contains(lines[i-1], "!n.Strict")) {
			t.Error("netio.go sets http.ProxyFromEnvironment outside an !n.Strict branch: strict_network must keep the proxy in config.json")
		}
	}
}

// Which environment variables the binary reads: a fixed set, none of them a credential.
func TestEnvironmentReadsAreAFixedNonCredentialSet(t *testing.T) {
	allowed := map[string]bool{"WIZ_TOKEN_CACHE": true, "WIZ_PROFILE": true, "WIZ_API_URL": true, "WIZ_RATE_LIMIT_RPS": true, "GODEBUG": true, "GOTRACEBACK": true}
	found := map[string]bool{}
	for _, f := range sources(t) {
		ast.Inspect(f.ast, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			x, sel, ok := selector(c.Fun)
			if !ok || x != "os" || (sel != "Getenv" && sel != "LookupEnv") {
				return true
			}
			lit, ok := c.Args[0].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s: os.%s with a non-literal name", f.path, sel)
				return true
			}
			name, _ := strconv.Unquote(lit.Value)
			found[name] = true
			if !allowed[name] {
				t.Errorf("%s: reads environment variable %s", f.path, name)
			}
			return true
		})
	}
	for _, must := range []string{"WIZ_TOKEN_CACHE", "WIZ_PROFILE", "WIZ_API_URL", "WIZ_RATE_LIMIT_RPS"} {
		if !found[must] {
			t.Errorf("expected a read of %s", must)
		}
	}
	// no source file mentions a credential variable
	for _, f := range sources(t) {
		if regexp.MustCompile(`(?i)WIZ_(CLIENT_SECRET|SECRET|TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|PASSWORD)\b`).MatchString(strings.ReplaceAll(f.raw, "WIZ_TOKEN_CACHE", "")) {
			t.Errorf("%s mentions a credential environment variable", f.path)
		}
	}
}

// The gate and its helpers contain no recursion of their own.
func TestTheGateHasNoRecursion(t *testing.T) {
	for _, f := range sources(t) {
		if f.pkg != "internal/gate" {
			continue
		}
		for _, d := range f.ast.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && id.Name == fn.Name.Name {
						t.Errorf("%s: %s calls itself", f.path, fn.Name.Name)
					}
				}
				return true
			})
		}
	}
}

// Nothing writes a token: no code in the binary prints with fmt/log, and stdout/stderr writes go through io.WriteString
// of sanitized text.  The structural half of that rule is the fmt ban above; this checks that error constructors never
// receive a variable named like a token.
func TestNoTokenVariableIsConcatenatedIntoAnError(t *testing.T) {
	tokenish := regexp.MustCompile(`(?i)^(token|tok|bearer|authorization|accessToken|refreshToken|rt|at|secret|newAT|newRT|stale)$`)
	for _, f := range sources(t) {
		ast.Inspect(f.ast, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			x, sel, ok := selector(c.Fun)
			if !ok || x != "wizerr" || sel != "New" || len(c.Args) < 2 {
				return true
			}
			ast.Inspect(c.Args[1], func(m ast.Node) bool {
				if id, ok := m.(*ast.Ident); ok && tokenish.MatchString(id.Name) {
					t.Errorf("%s: a token-like variable %q appears in an error message", f.path, id.Name)
				}
				return true
			})
			return true
		})
	}
}
