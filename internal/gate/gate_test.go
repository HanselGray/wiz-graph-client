// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"

	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

func sp(s string) *string { return &s }

func mustRefuse(t *testing.T, doc string, op *string, want wizerr.Code) *wizerr.Error {
	t.Helper()
	_, err := Check(doc, op)
	e := wizerr.Of(err)
	if e == nil {
		t.Fatalf("expected a refusal for %.60q, got %v", doc, err)
	}
	if want != "" && e.Code != want {
		t.Fatalf("code = %s, want %s (%s)", e.Code, want, e.Message)
	}
	return e
}

// The adversarial table.  Each row carries a baseline verdict; a row can override the expectation for
// this gate (go_expect) and then says why in its note.
func TestAdversarialTable(t *testing.T) {
	cases := testutil.GateCases(t)
	if len(cases) < 60 {
		t.Fatalf("only %d cases", len(cases))
	}
	items := map[string]int{}
	nAccept, nRefuse, overrides := 0, 0, 0
	for _, c := range cases {
		items[c.Item]++
		if c.Expect != c.Baseline {
			overrides++
			if c.Note == "" {
				t.Errorf("%q overrides the baseline verdict without a note", c.Label)
			}
		}
		if c.Expect == "accept" {
			nAccept++
		} else {
			nRefuse++
		}
		c := c
		t.Run(c.Item+"/"+c.Label, func(t *testing.T) {
			res, err := Check(c.Doc, nil)
			if c.Expect == "accept" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if len(res.DocumentSHA256) != 64 {
					t.Fatal("no document hash")
				}
				return
			}
			if wizerr.Of(err) == nil {
				t.Fatal("accepted a document the table says to refuse")
			}
		})
	}
	for _, item := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		if items[item] < 3 {
			t.Errorf("item %s has only %d cases", item, items[item])
		}
	}
	if nRefuse < 40 || nAccept < 30 {
		t.Errorf("table balance: %d accept, %d refuse", nAccept, nRefuse)
	}
	t.Logf("table: %d cases (%d accept, %d refuse), %d overrides of the baseline verdict", len(cases), nAccept, nRefuse, overrides)
}

func TestRefusalMessagesAreSingleLineAndBounded(t *testing.T) {
	for _, doc := range []string{"mutation\x1b[31m {\n a }", "query { a }\u202e" + strings.Repeat("x", 1000), "query { \u00e9 }"} {
		e := mustRefuse(t, doc, nil, "")
		if strings.ContainsAny(e.Message, "\x1b\n\r\u202e") || len(e.Message) > 400 {
			t.Errorf("message not clean: %q", e.Message)
		}
	}
	e := mustRefuse(t, "mutation { a }", nil, wizerr.ReadOnlyRefused)
	if !strings.Contains(e.Message, "is not allowed") {
		t.Errorf("callers look for 'not allowed': %q", e.Message)
	}
}

func TestResultFields(t *testing.T) {
	res, err := Check("query Foo($a:Int){ ...F } fragment F on T { x } fragment G on T { y }", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationName != "Foo" || len(res.Fragments) != 2 || res.Fragments[0] != "F" || res.Fragments[1] != "G" {
		t.Fatalf("%+v", res)
	}
	if len(res.DocumentSHA256) != 64 || res.TokenCount < 5 || res.DocumentBytes == 0 {
		t.Fatalf("%+v", res)
	}
}

// operationName absent or equal to the operation's name.
func TestOperationName(t *testing.T) {
	doc := "query Foo { a }"
	for _, ok := range []*string{nil, sp("Foo")} {
		if _, err := Check(doc, ok); err != nil {
			t.Errorf("%v", err)
		}
	}
	mustRefuse(t, doc, sp("Bar"), wizerr.ReadOnlyRefused)
	mustRefuse(t, "{ a }", sp("Foo"), wizerr.ReadOnlyRefused) // an anonymous operation cannot be selected by name
	mustRefuse(t, doc, sp(""), wizerr.ReadOnlyRefused)        // present but empty
}

func TestMutationHiddenBehindSecondOperationAndOperationNameRefused(t *testing.T) {
	doc := "query A { a } mutation B { b }"
	for _, name := range []*string{nil, sp("A"), sp("B")} {
		mustRefuse(t, doc, name, wizerr.ReadOnlyRefused)
		if _, _, err := BuildRequestBody(doc, nil, name); err == nil {
			t.Fatal("body built for a two-operation document")
		}
	}
}

func TestBodyIsOneJSONObjectWithExactKeys(t *testing.T) {
	body, res, err := BuildRequestBody("query Q { a }", json.RawMessage(`{"x": 1, "big": 12345678901234567890}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("not a JSON object: %v", err)
	}
	if len(obj) != 2 || obj["query"] == nil || obj["variables"] == nil {
		t.Fatalf("keys: %s", body)
	}
	if string(obj["variables"]) != `{"x":1,"big":12345678901234567890}` { // integers verbatim, never through float64
		t.Fatalf("variables: %s", obj["variables"])
	}
	body2, _, err := BuildRequestBody("query Q { a }", nil, sp("Q"))
	if err != nil {
		t.Fatal(err)
	}
	var obj2 map[string]json.RawMessage
	_ = json.Unmarshal(body2, &obj2)
	if len(obj2) != 3 || string(obj2["variables"]) != "null" || string(obj2["operationName"]) != `"Q"` {
		t.Fatalf("keys: %s", body2)
	}
	again, _ := Check("query Q { a }", nil)
	if res.DocumentSHA256 != again.DocumentSHA256 {
		t.Fatal("hash differs")
	}
}

// By construction: the gated value is an immutable Go string and the body is built from that same value.
func TestGatedBytesAreTheBytesSent(t *testing.T) {
	doc := `query { a(x: "naïve café é", y: "\u00e9") }`
	body, _, err := BuildRequestBody(doc, json.RawMessage(`{"v":"é","w":"\u0001"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range body {
		if c >= 0x7f || (c < 0x20) {
			t.Fatalf("body is not pure printable ASCII: %q", body)
		}
	}
	var got struct {
		Query     string
		Variables map[string]string
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Query != doc || got.Variables["v"] != "é" || got.Variables["w"] != "\x01" {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestVariablesMustBeAnObjectOrNullAndStrictJSON(t *testing.T) {
	for _, bad := range []string{`[1,2]`, `"x"`, `5`, `true`, `{"a":1,"a":2}`, `{"a":`, `{"a":NaN}`, `{"a":1} {"b":2}`, "\xff", `[{"query":"{ a }"},{"query":"{ b }"}]`} {
		if _, _, err := BuildRequestBody("{ a }", json.RawMessage(bad), nil); err == nil {
			t.Errorf("accepted variables %q", bad)
		}
	}
	for _, ok := range []string{`null`, `{}`, ` {"a": [1, 2, {"b": null}]} `} {
		if _, _, err := BuildRequestBody("{ a }", json.RawMessage(ok), nil); err != nil {
			t.Errorf("refused variables %q: %v", ok, err)
		}
	}
	// nesting over the variables depth limit
	deep := strings.Repeat(`{"a":`, config.MaxVariablesDepth+1) + "1" + strings.Repeat("}", config.MaxVariablesDepth+1)
	if _, _, err := BuildRequestBody("{ a }", json.RawMessage(deep), nil); err == nil {
		t.Error("accepted variables nested deeper than the limit")
	}
	atLimit := strings.Repeat(`{"a":`, config.MaxVariablesDepth) + "1" + strings.Repeat("}", config.MaxVariablesDepth)
	if _, _, err := BuildRequestBody("{ a }", json.RawMessage(atLimit), nil); err != nil {
		t.Errorf("refused variables at the depth limit: %v", err)
	}
	// an invalid document is refused before variables are looked at
	if _, _, err := BuildRequestBody("mutation { a }", nil, nil); err == nil {
		t.Error("mutation body built")
	}
}

func TestBodyMarshalFailureIsARefusal(t *testing.T) {
	old := marshalBody
	marshalBody = func(any) ([]byte, error) { return nil, errors.New("boom") }
	defer func() { marshalBody = old }()
	if _, _, err := BuildRequestBody("{ a }", nil, nil); wizerr.CodeOf(err) != wizerr.ReadOnlyRefused {
		t.Fatalf("%v", err)
	}
}

// ---- limits, each at the limit and limit + 1 ---------------------------------------------------------------
func padDoc(total int) string {
	base := "query { a } #"
	return base + strings.Repeat("x", total-len(base))
}

func TestDocumentSizeLimitBoundary(t *testing.T) {
	if _, err := Check(padDoc(config.MaxDocBytes), nil); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	mustRefuse(t, padDoc(config.MaxDocBytes+1), nil, wizerr.LimitExceeded)
}

func TestDocumentSizeCountsBytesNotCharacters(t *testing.T) {
	// a string literal holds the multi-byte characters, since a comment may not hold non-ASCII
	base := `query { a(x: "`
	n := (config.MaxDocBytes - len(base) - 3) / 2
	doc := base + strings.Repeat("é", n) + `") }`
	if len(doc) > config.MaxDocBytes {
		t.Fatalf("test document is %d bytes", len(doc))
	}
	if _, err := Check(doc, nil); err != nil {
		t.Fatalf("under the limit in bytes: %v", err)
	}
	mustRefuse(t, doc+strings.Repeat("é", 10), nil, wizerr.LimitExceeded)
}

func TestNestingLimitBoundary(t *testing.T) {
	ok := "query " + strings.Repeat("{ a ", config.MaxNesting) + strings.Repeat("}", config.MaxNesting)
	over := "query " + strings.Repeat("{ a ", config.MaxNesting+1) + strings.Repeat("}", config.MaxNesting+1)
	if _, err := Check(ok, nil); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, over, nil, wizerr.LimitExceeded)
}

func TestTokenLimitBoundary(t *testing.T) {
	ok := "{" + strings.Repeat(" a", config.MaxTokens-2) + "}"
	res, err := Check(ok, nil)
	if err != nil || res.TokenCount != config.MaxTokens {
		t.Fatalf("at the limit: %v %+v", err, res)
	}
	mustRefuse(t, "{"+strings.Repeat(" a", config.MaxTokens-1)+"}", nil, wizerr.LimitExceeded)
}

func TestVariablesSizeLimitBoundary(t *testing.T) {
	overhead := len(`{"k":""}`)
	ok := `{"k":"` + strings.Repeat("x", config.MaxVariablesBytes-overhead) + `"}`
	if _, _, err := BuildRequestBody("{ a }", json.RawMessage(ok), nil); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	over := `{"k":"` + strings.Repeat("x", config.MaxVariablesBytes-overhead+1) + `"}`
	_, _, err := BuildRequestBody("{ a }", json.RawMessage(over), nil)
	if wizerr.CodeOf(err) != wizerr.LimitExceeded {
		t.Fatalf("over the limit: %v", err)
	}
	// the limit is measured on the ASCII-escaped form that is actually sent
	esc := `{"k":"` + strings.Repeat("é", config.MaxVariablesBytes/6) + `"}`
	if _, _, err := BuildRequestBody("{ a }", json.RawMessage(esc), nil); wizerr.CodeOf(err) != wizerr.LimitExceeded {
		t.Fatalf("escaped size not counted: %v", err)
	}
}

func TestIntrospectionPassesSameGateAndLimits(t *testing.T) {
	if _, err := Check(`{ __type(name: "Query") { name } }`, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(`{ __schema { types { name } } }`, nil); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, "{ __schema { types { name } } } #"+strings.Repeat("#", config.MaxDocBytes), nil, wizerr.LimitExceeded)
}

// ---- stage 1 ---------------------------------------------------------------------------------------------------
func TestStage1Bytes(t *testing.T) {
	mustRefuse(t, "query { a }\xff", nil, wizerr.ReadOnlyRefused) // invalid UTF-8
	mustRefuse(t, "query { a }\x00", nil, wizerr.ReadOnlyRefused) // NUL
	mustRefuse(t, "query { a }\x7f", nil, wizerr.ReadOnlyRefused) // DEL
	mustRefuse(t, "query { a(x:\"\u0085\") }", nil, "")           // C1 inside a string
	mustRefuse(t, "query { a(x:\"\u009f\") }", nil, "")           // C1 inside a string, upper bound
	mustRefuse(t, "# \u0080\nquery { a }", nil, "")               // C1 inside a comment
	if _, err := Check("query\t{\n a\r\n}", nil); err != nil {    // tab, LF, CR are fine
		t.Fatal(err)
	}
	if _, err := Check("query { a(x: \"\u00a0\u00c2\u00a1\") }", nil); err != nil { // U+00A0 and a U+00C2 not followed by a C1 byte
		t.Fatal(err)
	}
}

// ---- stage 2, 3, 4: parse, AST, panic ---------------------------------------------------------------------------
func TestPanicInPrescanOrParseIsARefusal(t *testing.T) {
	oldPre, oldParse := prescanFn, parseFn
	defer func() { prescanFn, parseFn = oldPre, oldParse }()

	prescanFn = func(*ast.Source) (int, error) { panic("injected prescan panic with canary-TOKEN-123") }
	e := mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
	if strings.Contains(e.Message, "canary") || strings.Contains(e.Message, "injected") {
		t.Fatalf("panic value leaked: %q", e.Message)
	}
	prescanFn = oldPre

	parseFn = func(*ast.Source, int) (*ast.QueryDocument, error) { panic(errors.New("injected parse panic")) }
	mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)

	// a nil-pointer panic from inside the parser path (a nil operation) is the same
	parseFn = func(*ast.Source, int) (*ast.QueryDocument, error) {
		return &ast.QueryDocument{Operations: ast.OperationList{nil}}, nil
	}
	mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
}

func TestParserOutcomesAreCheckedFromTheAST(t *testing.T) {
	old := parseFn
	defer func() { parseFn = old }()
	res := func(qd *ast.QueryDocument, err error) {
		parseFn = func(*ast.Source, int) (*ast.QueryDocument, error) { return qd, err }
	}

	res(nil, nil)
	mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
	res(&ast.QueryDocument{}, nil) // zero operations
	mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
	res(&ast.QueryDocument{Operations: ast.OperationList{{Operation: ast.Query}, {Operation: ast.Query}}}, nil)
	mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
	for _, op := range []ast.Operation{ast.Mutation, ast.Subscription, "bogus"} {
		res(&ast.QueryDocument{Operations: ast.OperationList{{Operation: op}}}, nil)
		mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
	}
	res(nil, errors.New("not a gqlerror"))
	if e := mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused); !strings.Contains(e.Message, "parse error") {
		t.Fatalf("%q", e.Message)
	}
	res(nil, gqlerror.Errorf("exceeded token limit of %d", 5))
	mustRefuse(t, "{ a }", nil, wizerr.LimitExceeded)
	res(nil, gqlerror.Errorf("exceeded maximum nesting depth of %d", 5))
	mustRefuse(t, "{ a }", nil, wizerr.LimitExceeded)
	res(nil, gqlerror.Errorf("Unexpected \x1b[31mName \"foo\"\nforged line"))
	e := mustRefuse(t, "{ a }", nil, wizerr.ReadOnlyRefused)
	if strings.ContainsAny(e.Message, "\x1b\n") {
		t.Fatalf("parser text not sanitized: %q", e.Message)
	}
	// the happy path through the AST: a query with fragments
	res(&ast.QueryDocument{Operations: ast.OperationList{{Operation: ast.Query, Name: "Q"}}, Fragments: ast.FragmentDefinitionList{{Name: "F"}}}, nil)
	r, err := Check("{ a }", sp("Q"))
	if err != nil || r.OperationName != "Q" || len(r.Fragments) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

// The Go gate must use the token-limited parser, never ParseQuery.
func TestParseIsCalledWithTheTokenLimit(t *testing.T) {
	old := parseFn
	defer func() { parseFn = old }()
	got := -1
	parseFn = func(src *ast.Source, limit int) (*ast.QueryDocument, error) {
		got = limit
		return old(src, limit)
	}
	if _, err := Check("{ a }", nil); err != nil {
		t.Fatal(err)
	}
	if got != config.MaxTokens {
		t.Fatalf("token limit passed to the parser = %d", got)
	}
}

// The library's own nesting bound (1000) is not what we rely on: our pre-scan stops at 32 first, and no input can
// reach the recursive parser deeper than that (gqlparser #516 class).
func TestExtremeNestingNeverReachesTheRecursiveParser(t *testing.T) {
	old := parseFn
	defer func() { parseFn = old }()
	called := false
	parseFn = func(src *ast.Source, limit int) (*ast.QueryDocument, error) { called = true; return old(src, limit) }
	for _, n := range []int{33, 1000, 10_000, 1_000_000} {
		called = false
		mustRefuse(t, strings.Repeat("{", n), nil, wizerr.LimitExceeded)
		if called {
			t.Fatalf("the parser ran on %d nested braces", n)
		}
	}
	mustRefuse(t, "query { a(x: "+strings.Repeat("[", 5000)+strings.Repeat("]", 5000)+") }", nil, wizerr.LimitExceeded)
	mustRefuse(t, "query "+strings.Repeat("(", 400)+strings.Repeat(")", 400)+" { a }", nil, wizerr.LimitExceeded)
}

func TestPrescanRefusals(t *testing.T) {
	mustRefuse(t, "} query { a }", nil, wizerr.ReadOnlyRefused)            // closer with nothing open
	mustRefuse(t, "query { a } # naïve café", nil, wizerr.ReadOnlyRefused) // non-ASCII in a comment
	mustRefuse(t, "# a\u2028 mutation { b }\nquery { a }", nil, wizerr.ReadOnlyRefused)
	if _, err := Check("query { a(x: \"naïve café\") }", nil); err != nil { // non-ASCII in a string is fine
		t.Fatal(err)
	}
	if _, err := Check("query { a(x: \"\"\"naïve café\"\"\") }", nil); err != nil { // and in a block string
		t.Fatal(err)
	}
}

// Every refusal is a typed error with one of the two gate codes.
func TestRefusalCodes(t *testing.T) {
	for _, c := range testutil.GateCases(t) {
		if c.Expect != "refuse" {
			continue
		}
		_, err := Check(c.Doc, nil)
		switch wizerr.CodeOf(err) {
		case wizerr.ReadOnlyRefused, wizerr.LimitExceeded:
		default:
			t.Errorf("%q: code %s", c.Label, wizerr.CodeOf(err))
		}
	}
}

// Go-only rows: where gqlparser is more lenient than the specification and graphql-js (found by the differential run), the
// Go gate refuses.  Each accept row is the nearest legitimate neighbour, so the refusals do not reach real queries.
func TestGoHardeningCases(t *testing.T) {
	var f struct {
		Cases []struct{ Label, Doc, Expect string }
	}
	if err := json.Unmarshal(testutil.ReadTestdata(t, "gate/go-cases.json"), &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 15 {
		t.Fatal("table too small")
	}
	for _, c := range f.Cases {
		_, err := Check(c.Doc, nil)
		if (err == nil) != (c.Expect == "accept") {
			t.Errorf("%s: %q: %v", c.Label, c.Doc, err)
		}
	}
}
