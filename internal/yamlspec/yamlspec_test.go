// SPDX-License-Identifier: Apache-2.0

package yamlspec

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/HanselGray/wiz-graph-client/internal/gate"
	"github.com/HanselGray/wiz-graph-client/internal/strictjson"
)

const kyamlSpec = `---
# a spec in KYAML style
{
  query: [
    "query Issues($first: Int, $f: IssueFilters) {",
    "  issuesV2(first: $first, filterBy: $f) { nodes { id } }  # records",
    "}",
  ],
  variables: { first: 5, f: { severity: ["CRITICAL", "HIGH"], hasFix: true, limit: 2.5, none: null }, },
  operation: "Issues",
}
`

const blockSpec = `# the same spec as block YAML
query: |
  query Issues($first: Int, $f: IssueFilters) {
    issuesV2(first: $first, filterBy: $f) { nodes { id } }  # records
  }
variables:
  first: 5
  f:
    severity: [CRITICAL, HIGH]
    hasFix: true
    limit: 2.5
    none: null
operation: Issues
`

const jsonSpec = `{"query":"query Issues($first: Int, $f: IssueFilters) {\n  issuesV2(first: $first, filterBy: $f) { nodes { id } }  # records\n}","variables":{"first":5,"f":{"severity":["CRITICAL","HIGH"],"hasFix":true,"limit":2.5,"none":null}},"operation":"Issues"}`

func TestKYAMLBlockAndJSONSpecsDecodeToTheSameQuery(t *testing.T) {
	wantVars := `{"f":{"hasFix":true,"limit":2.5,"none":null,"severity":["CRITICAL","HIGH"]},"first":5}`
	for name, in := range map[string]string{"kyaml": kyamlSpec, "block": blockSpec, "json": jsonSpec} {
		q, err := Load([]byte(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.HasPrefix(q.Doc, "query Issues($first: Int, $f: IssueFilters) {\n  issuesV2(") || !strings.Contains(q.Doc, "# records") {
			t.Errorf("%s: query %q", name, q.Doc)
		}
		if string(q.Variables) != wantVars || q.Operation != "Issues" {
			t.Errorf("%s: variables %s operation %q", name, q.Variables, q.Operation)
		}
		wantForm := map[string]string{"kyaml": "yaml", "block": "yaml", "json": "json"}[name]
		if q.Form != wantForm {
			t.Errorf("%s: form %q", name, q.Form)
		}
		if got := strings.Join(q.VariableNames(), ","); got != "f,first" {
			t.Errorf("%s: names %s", name, got)
		}
		if _, err := gate.Check(q.Doc, &q.Operation); err != nil {
			t.Errorf("%s: gate: %v", name, err)
		}
	}
}

func TestGraphQLStaysGraphQL(t *testing.T) {
	for _, in := range []string{
		`{ projects(first: 1) { nodes { id } } }`, `query Q { a }`, "# c\n{ a }", `{ query { id } }`, `{ query: projects { id } }`, `{ operation: x { id } }`,
		`{ "query": projects }`, `{ queryx: "a" }`, `{ __typename }`, `mutation { a }`, "",
	} {
		q, err := Load([]byte(in))
		if err != nil || q.Form != "graphql" || q.Doc != in {
			t.Errorf("%q: %+v %v", in, q, err)
		}
	}
	for _, in := range []string{
		"---", "---\n{}", `{ query: "x" }`, `{ "query": "x" }`, `{"query":"x"}`, "query: x", "variables:\n  a: 1", `operation: A`, "'query': x", "\"query\" : x",
		"\xEF\xBB\xBF{ query: \"x\" }", `{ query: 'x' }`, `{ query: [ "x" ] }`, "# c\n\nquery: |\n  { a }",
	} {
		if !Detect([]byte(in)) {
			t.Errorf("%q should be a spec", in)
		}
	}
}

func TestPlainScalarsFollowTheCoreSchema(t *testing.T) {
	q, err := Load([]byte("query: \"{ a }\"\nvariables:\n  a: no\n  b: yes\n  c: on\n  d: off\n  e: y\n  f: 2026-12-11\n  g: 0123\n  h: 1_000\n  i: 0x1f\n  j: true\n  k: ~\n  l: \"1\"\n  m: 12345678901234567890123\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"no","b":"yes","c":"on","d":"off","e":"y","f":"2026-12-11","g":83,"h":1000,"i":31,"j":true,"k":null,"l":"1","m":1.2345678901234568e+22}`
	if string(q.Variables) != want {
		t.Errorf("got  %s\nwant %s", q.Variables, want)
	}
}

// pos is the text whose first occurrence marks the expected line and column.
func TestRefusals(t *testing.T) {
	deep := strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1)
	lol := "query: x\nvariables:\n  a: &a [x, x, x]\n  b: &b [*a, *a, *a]\n  c: &c [*b, *b, *b]\n"
	cases := []struct{ name, in, pos, want string }{
		{"anchor", "query: \"{ a }\"\nvariables:\n  a: &x 1\n", "&x", "variables.a: anchor"},
		{"alias", "query: \"{ a }\"\nvariables:\n  a: &x 1\n  b: *x\n", "&x", "anchor"},
		{"billion laughs", lol, "&a", "variables.a: anchor"},
		{"alias without an anchor", "query: \"{ a }\"\nvariables: { a: *x }\n", "", "unknown anchor"},
		{"merge key", "query: \"{ a }\"\nvariables:\n  <<: { a: 1 }\n", "<<", "merge key"},
		{"custom tag", "query: !secret \"{ a }\"\n", "!secret", "tag"},
		{"set tag", "query: \"x\"\nvariables: !!set { a }\n", "!!set", "tag"},
		{"timestamp tag", "query: \"x\"\nvariables: { a: !!timestamp 2026-12-11 }\n", "!!timestamp", "tag"},
		{"tag does not match", "query: \"x\"\nvariables: !!seq { a: 1 }\n", "!!seq", "does not match"},
		{"duplicate key", "query: \"{ a }\"\nvariables:\n  filterBy:\n    severity: 1\n    severity: 2\n", "severity: 2", `variables.filterBy: duplicate key "severity"`},
		{"duplicate top key", "query: \"a\"\nquery: \"b\"\n", `query: "b"`, `duplicate key "query"`},
		{"duplicate quoted and bare", "{ query: \"a\", \"query\": \"b\" }", `"query": "b"`, "duplicate key"},
		{"integer key", "query: \"x\"\nvariables:\n  1: a\n", "1: a", "not a string"},
		{"bool key", "query: \"x\"\nvariables:\n  true: a\n", "true: a", "not a string"},
		{"null key", "query: \"x\"\nvariables:\n  null: a\n", "null: a", "not a string"},
		{"mapping key", "query: \"x\"\nvariables:\n  ? { a: 1 }\n  : b\n", "{ a: 1 }", "mapping or a list"},
		{"NaN", "query: \"x\"\nvariables: { a: .nan }\n", ".nan", "variables.a: number"},
		{"infinity", "query: \"x\"\nvariables: { a: -.inf }\n", "-.inf", "variables.a: number"},
		{"int over int64", "query: \"x\"\nvariables: { a: 9223372036854775808 }\n", "9223372036854775808", "int64"},
		{"second document", "query: \"a\"\n---\nquery: \"b\"\n", "---", "one query per call"},
		{"stream of empty documents", "---\nquery: a\n---\n", "", "one query per call"},
		{"nesting", "query: \"x\"\nvariables: { a: " + deep + " }\n", "", "nesting deeper"},
		{"empty document", "---\n", "", "not a mapping"},
		{"only a comment", "# nothing\n", "", "empty file"},
		{"top level list", "- a\n", "- a", "not a mapping"},
		{"top level scalar", "---\nhello\n", "hello", "not a mapping"},
		{"unknown field with a suggestion", "querry: \"{ a }\"\n", "querry", `unknown field "querry" (valid: query, variables, operation); did you mean "query"?`},
		{"unknown field without one", "{ query: \"x\", limit: 5 }", "limit", `unknown field "limit" (valid: query, variables, operation)`},
		{"paginate is not a field", "{ query: \"x\", paginate: {} }", "paginate", "unknown field"},
		{"missing query", "variables: { a: 1 }\n", "variables", "missing field query"},
		{"query a number", "query: 5\n", "5", "query: must be a string"},
		{"query list with a number", "query: [\"a\", 5]\n", "5", "query[1]: must be a string"},
		{"empty query", "query: \"  \"\n", "\"  \"", "query: is empty"},
		{"variables a list", "query: x\nvariables: [1]\n", "[1]", "variables: must be a mapping"},
		{"variables null", "query: x\nvariables:\n", "", "variables: must be a mapping"},
		{"operation not a name", "query: x\noperation: \"a b\"\n", `"a b"`, "operation: must be a GraphQL name"},
		{"variables too deep", "query: x\nvariables: " + strings.Repeat("{ a: ", 17) + "1" + strings.Repeat(" }", 17) + "\n", "", "variables: nested deeper than 16"},
		{"syntax error", "query: \"unterminated\n", "", "unexpected"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.in))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		e := err.(*Error)
		if c.pos != "" {
			idx := strings.Index(c.in, c.pos)
			line := strings.Count(c.in[:idx], "\n") + 1
			col := idx - (strings.LastIndex(c.in[:idx], "\n") + 1) + 1
			if e.Line != line || e.Col != col {
				t.Errorf("%s: at %d:%d, want %d:%d (%v)", c.name, e.Line, e.Col, line, col, err)
			}
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q lacks %q", c.name, err.Error(), c.want)
		}
		if strings.ContainsAny(err.Error(), "\n\r") {
			t.Errorf("%s: more than one line: %q", c.name, err.Error())
		}
	}
}

func TestSizeAndDepthGuards(t *testing.T) {
	// larger than the cap: refused before any YAML is read
	huge := "query: \"" + strings.Repeat("x", MaxBytes) + "\"\n"
	if _, err := Parse([]byte(huge)); err == nil || !err.(*Error).Limit || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("huge: %v", err)
	}
	// exactly at the cap is read
	atCap := "query: \"" + strings.Repeat("x", MaxBytes-10) + "\"\n"
	if len(atCap) != MaxBytes {
		t.Fatal("arithmetic")
	}
	if _, err := Parse([]byte(atCap)); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	// a deep sequence inside the cap: the library's own limit or ours stops it, quickly
	for _, d := range []int{100, 20000, MaxBytes - 2} {
		in := "query: x\nvariables: { a: " + strings.Repeat("[", min(d, MaxBytes-40)) + " }\n"
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("depth %d accepted", d)
		}
	}
	// the exact depth limit
	ok := "query: x\nvariables: { a: " + strings.Repeat("{ a: ", MaxDepth-3) + "1" + strings.Repeat(" }", MaxDepth-3) + " }\n"
	if _, err := Parse([]byte(ok)); err != nil && !strings.Contains(err.Error(), "variables: nested deeper") {
		t.Fatalf("near the limit: %v", err)
	}
	// an alias bomb is stopped at its first anchor, before anything is expanded
	var b strings.Builder
	b.WriteString("query: x\nvariables:\n  l0: &l0 [a, a, a, a, a, a, a, a, a]\n")
	for i := 1; i < 12; i++ {
		b.WriteString("  l" + strconv.Itoa(i) + ": &l" + strconv.Itoa(i) + " [" + strings.Repeat("*l"+strconv.Itoa(i-1)+",", 8) + "]\n")
	}
	if _, err := Parse([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Fatalf("bomb: %v", err)
	}
}

func TestMessagesAreOneSafeLine(t *testing.T) {
	for _, in := range []string{"query: x\nvariables:\n  \"é\\u001b[31m\": !bad 1\n", "{ query: \"x\", \"" + strings.Repeat("k", 100) + "\": 1 }", "query: [\x01]"} {
		_, err := Parse([]byte(in))
		if err == nil {
			continue
		}
		for _, r := range err.Error() {
			if r < 0x20 || r > 0x7e {
				t.Errorf("%q: raw %U in %q", in, r, err.Error())
			}
		}
	}
}

var seeds = []string{
	kyamlSpec, blockSpec, jsonSpec, `{ projects(first: 1) { nodes { id } } }`, `query Q { a }`, "query: x\n---\nquery: y", "query: &a x\nvariables: { a: *a }",
	"{ query: \"x\", variables: { a: [1, 2.5, null, true, \"s\"] }, operation: \"X\" }", "---\n", "query: !!str 1", "query: x\nvariables: { <<: 1 }",
	"query: |\n  { a }\n", "# c\nquery: >\n  { a }\n", "query: 'x'\nvariables: {a: .inf}", "\xEF\xBB\xBFquery: x", "query: \"\\u00e9\\ud83d\"",
	strings.Repeat("[", 300), "query: x\nvariables: " + strings.Repeat("{a: ", 30), "? a\n: b", "query: x\r\nvariables:\r\n  a: 1\r\n",
}

// FuzzQuerySpec runs the whole path of a query file: detection, the YAML reader, the strict decode and the read-only gate.
func FuzzQuerySpec(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		q, err := Load(in)
		if err != nil {
			e, ok := err.(*Error)
			if !ok || e.Msg == "" || strings.ContainsAny(e.Error(), "\n\r") {
				t.Fatalf("bad error %#v", err)
			}
			for _, r := range e.Error() {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("raw character %U in %q", r, e.Error())
				}
			}
			return
		}
		if q.Form == "graphql" {
			if q.Doc != string(in) || Detect(in) {
				t.Fatal("GraphQL text changed or was a spec")
			}
		} else {
			if len(in) > MaxBytes || strings.TrimSpace(q.Doc) == "" || !utf8.ValidString(q.Doc) {
				t.Fatalf("a spec with a bad query: %+v", q)
			}
			if q.Variables != nil {
				if _, err := strictjson.Compact(q.Variables, 16); err != nil || q.Variables[0] != '{' {
					t.Fatalf("variables: %v %s", err, q.Variables)
				}
			}
			if q.Operation != "" && !nameRe.MatchString(q.Operation) {
				t.Fatalf("operation %q", q.Operation)
			}
		}
		op := &q.Operation
		if q.Operation == "" {
			op = nil
		}
		_, _, _ = gate.BuildRequestBody(q.Doc, q.Variables, op) // must not panic; a refusal is fine
	})
}

// FuzzYAMLNode feeds the same inputs straight to the YAML library's Node decoder, to find a panic or a hang in the library.
func FuzzYAMLNode(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > MaxBytes {
			return
		}
		dec := yaml.NewDecoder(bytes.NewReader(in))
		for i := 0; i < 4; i++ {
			var n yaml.Node
			if dec.Decode(&n) != nil {
				return
			}
		}
	})
}
