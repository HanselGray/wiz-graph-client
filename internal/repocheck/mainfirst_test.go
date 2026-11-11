package repocheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// (amended 2026-11-11 after the review the fix): the first statement of main is debug.SetTraceback("none").
func TestSetTracebackNoneIsTheFirstStatementOfMain(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root(), "cmd", "wiz", "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" || fn.Recv != nil {
			continue
		}
		if len(fn.Body.List) == 0 {
			t.Fatal("main is empty")
		}
		es, ok := fn.Body.List[0].(*ast.ExprStmt)
		call, ok2 := es.X.(*ast.CallExpr)
		if !ok || !ok2 {
			t.Fatal("the first statement of main is not a call")
		}
		x, sel, _ := selector(call.Fun)
		lit, isLit := call.Args[0].(*ast.BasicLit)
		if x != "debug" || sel != "SetTraceback" || len(call.Args) != 1 || !isLit || lit.Value != `"none"` {
			t.Fatalf("the first statement of main must be debug.SetTraceback(%q)", "none")
		}
		return
	}
	t.Fatal("no main function found")
}
