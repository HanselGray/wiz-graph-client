package repocheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// (corrected 2026-11-12): production code SHOULD NOT start goroutines, and any `go` statement it does add MUST recover at
// the top of the goroutine, because a panic in a goroutine nobody recovers kills the process with a goroutine dump.  This
// source check makes the rule mechanical: every `go` statement in the files linked into the binary must be on this list, and
// the goroutine it starts must be a function literal whose first statement defers a function literal that calls recover().
//
// The list starts empty: production has no goroutines.  An entry is "<repository path>:<enclosing function>".  Adding one is a
// change to a security-critical file (this directory is listed in SECURITY-CRITICAL.txt) and needs the differential review.
var goStatementAllowlist = map[string]bool{}

// goStatementProblems returns one line per `go` statement in f that breaks the rule above.
func goStatementProblems(fset *token.FileSet, rel string, f *ast.File, allow map[string]bool) []string {
	var out []string
	check := func(owner string, root ast.Node) {
		ast.Inspect(root, func(n ast.Node) bool {
			g, ok := n.(*ast.GoStmt)
			if !ok {
				return true
			}
			pos := fset.Position(g.Pos())
			where := rel + ":" + owner
			switch {
			case !allow[where]:
				out = append(out, where+" (line "+itoa(pos.Line)+"): go statement not on the allowlist")
			case !recoversAtTop(g):
				out = append(out, where+" (line "+itoa(pos.Line)+"): the goroutine is not a function literal whose first statement is a deferred func that calls recover()")
			}
			return true
		})
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			check(funcName(d), d)
		case *ast.GenDecl:
			check("(package level)", d)
		}
	}
	return out
}

func itoa(n int) string {
	s := ""
	if n == 0 {
		return "0"
	}
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func funcName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t := d.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// recoversAtTop reports whether the go statement starts a function literal whose first statement is `defer func() { ... recover() ... }()`.
func recoversAtTop(g *ast.GoStmt) bool {
	lit, ok := g.Call.Fun.(*ast.FuncLit)
	if !ok || len(lit.Body.List) == 0 {
		return false
	}
	def, ok := lit.Body.List[0].(*ast.DeferStmt)
	if !ok {
		return false
	}
	inner, ok := def.Call.Fun.(*ast.FuncLit)
	if !ok {
		return false
	}
	found := false
	ast.Inspect(inner.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "recover" {
				found = true
			}
		}
		return true
	})
	return found
}

func TestEveryGoStatementInProductionCodeIsAllowedAndRecovers(t *testing.T) {
	for _, s := range sources(t) {
		if s.fset.Position(s.ast.Package).Line == 0 { // the positions in a report must come from the FileSet that parsed the file
			t.Fatalf("%s: its FileSet does not know the file", s.path)
		}
		for _, p := range goStatementProblems(s.fset, s.path, s.ast, goStatementAllowlist) {
			t.Errorf("the control: %s", p)
		}
	}
	for k := range goStatementAllowlist {
		if !strings.Contains(k, ":") {
			t.Errorf("allowlist entry %q is not <path>:<function>", k)
		}
	}
}

// The check must be able to fail: seeded bad sources.
func TestTheGoStatementCheckFiresOnSeededNegatives(t *testing.T) {
	const head = "package p\nfunc work() {}\n"
	cases := []struct {
		name  string
		body  string
		allow map[string]bool
		bad   bool
	}{
		{"none", "func f() { work() }", nil, false},
		{"go statement off the list", "func f() { go func() { work() }() }", nil, true},
		{"on the list, no recover", "func f() { go func() { work() }() }", map[string]bool{"x.go:f": true}, true},
		{"on the list, named function", "func f() { go work() }", map[string]bool{"x.go:f": true}, true},
		{"on the list, recover not first", "func f() { go func() { work(); defer func() { recover() }() }() }", map[string]bool{"x.go:f": true}, true},
		{"on the list, defer recover() directly", "func f() { go func() { defer recover(); work() }() }", map[string]bool{"x.go:f": true}, true},
		{"on the list, defer of a func that does not recover", "func f() { go func() { defer func() { work() }(); work() }() }", map[string]bool{"x.go:f": true}, true},
		{"package level go statement", "var _ = func() int { go func() { work() }(); return 0 }()", nil, true},
		{"method", "type T struct{}\nfunc (t *T) m() { go func() { work() }() }", nil, true},
		{"on the list, recovers at the top", "func f() { go func() { defer func() { _ = recover() }(); work() }() }", map[string]bool{"x.go:f": true}, false},
		{"method on the list, recovers at the top", "type T struct{}\nfunc (t *T) m() { go func() { defer func() { _ = recover() }(); work() }() }", map[string]bool{"x.go:T.m": true}, false},
	}
	for _, c := range cases {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", head+c.body, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := goStatementProblems(fset, "x.go", f, c.allow)
		if (len(got) > 0) != c.bad {
			t.Errorf("%s: problems=%v, want bad=%v", c.name, got, c.bad)
		}
	}
}
