// SPDX-License-Identifier: Apache-2.0

package yamlspec

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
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
		`{ "query": projects }`, `{ __typename }`, `mutation { a }`, "",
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

// validGraphQL is true when gqlparser reads src as an executable document or as type-system definitions.
func validGraphQL(src string) bool {
	in := &ast.Source{Name: "t", Input: src}
	if _, err := parser.ParseQueryWithTokenLimit(in, 100000); err == nil {
		return true
	}
	_, err := parser.ParseSchema(in)
	return err == nil
}

// A first key that is a misspelling of query, variables or operation reads as a spec with a mistake, and Load reports it with the
// did-you-mean error instead of sending the text to the gate as GraphQL.
func TestMisspelledFirstKeyReadsAsASpecWithADidYouMean(t *testing.T) {
	for _, c := range []struct{ in, hint string }{
		{"querry: \"{ a }\"\n", "query"}, {"quer: \"{ a }\"\n", "query"}, {"qeury: \"{ a }\"\n", "query"}, {"Query: \"{ a }\"\n", "query"},
		{"QUERY: \"{ a }\"\n", "query"}, {"quer: |\n  { a }\n", "query"}, {"# c\nquerry: x\n", "query"},
		{"varibles:\n  a: 1\nquery: x\n", "variables"}, {"variable: { a: 1 }\n", "variables"}, {"vairables: { a: 1 }\n", "variables"},
		{"opration: A\nquery: x\n", "operation"}, {"operaton: A\n", "operation"}, {"Operations: A\n", "operation"},
		{`{ querry: "{ a }" }`, "query"}, {`{ varibles: { a: 1 } }`, "variables"}, {`{ "querry": "{ a }" }`, "query"}, {`{"quer":"{ a }"}`, "query"},
		{"'querry': x\n", "query"}, {"\"querry\" : x\n", "query"}, {"\xEF\xBB\xBFquerry: x\n", "query"}, {"{\n  querry: [\"{ a }\"],\n}", "query"},
	} {
		if !Detect([]byte(c.in)) {
			t.Errorf("%q: not detected as a spec", c.in)
			continue
		}
		_, err := Load([]byte(c.in))
		if err == nil {
			t.Errorf("%q: accepted", c.in)
			continue
		}
		msg := err.Error()
		if c.hint != "" && !strings.Contains(msg, "unknown field") && !strings.Contains(msg, "missing field") {
			t.Errorf("%q: %q", c.in, msg)
		}
		if c.hint != "" && strings.Contains(msg, "unknown field") && !strings.Contains(msg, fmt.Sprintf("did you mean %q?", c.hint)) {
			t.Errorf("%q: %q lacks the suggestion %q", c.in, msg, c.hint)
		}
		if strings.Contains(msg, "document refused") || strings.Contains(msg, "unexpected") {
			t.Errorf("%q: read as GraphQL: %q", c.in, msg)
		}
	}
	// the one the issue was about
	_, err := Load([]byte("querry: \"{ a }\"\n"))
	if err == nil || !strings.Contains(err.Error(), `1:1: unknown field (valid: query, variables, operation); did you mean "query"?`) {
		t.Fatalf("%v", err)
	}
}

// Valid GraphQL is never read as a spec, whatever the first word is: shorthand queries, aliases that are near a spec key,
// anonymous and named operations, comments and commas first, type-system definitions.
func TestNearMissDetectionNeverTakesValidGraphQL(t *testing.T) {
	docs := []string{
		`{ query { id } }`, `{ query: projects { id } }`, `{ quer: projects { id } }`, `{ querry: projects { id } }`, `{ Query: projects { id } }`,
		`{ varibles: projects { id } }`, `{ variable: projects { id } }`, `{ opration: projects { id } }`, `{ operations: projects { id } }`,
		"{ quer:\n  projects { id } }", "{ quer: # why\n  projects { id } }", `{ quer: , projects { id } }`, `{ quer:,,projects }`,
		`{ quer : projects { id } }`, `{ quer: a, querry: b, queries: c }`, `query { a }`, `query { quer: a }`, `query Q { a }`, `query Q($a: Int) { a(x: $a) }`,
		`query($a: Int) { a }`, "query\n{ a }", "query (\n$a: Int) { a }", `mutation { a }`, `subscription { a }`, `fragment F on T { a }`,
		"# querry: x\n{ a }", "# c\nquery { a }", "{ a(querry: 1) }", `{ a(quer: "x") }`, `{ a { quer: b } }`, `{ ...F } fragment F on T { querry: a }`,
		`type Query { a: Int }`, `extend type Query { quer: Int }`, `"""query: x""" type A { a: Int }`, `"querry" type A { a: Int }`, `schema { query: Query }`,
		`input I { querry: Int, variable: Int }`, `interface I { operations: Int }`, `{ __typename }`, `{ queryx: projects }`,
		`query Q($v: Int) { quer: a(x: $v) }`, "\xEF\xBB\xBF{ quer: a }",
	}
	for _, d := range docs {
		valid := validGraphQL(d)
		if Detect([]byte(d)) && valid {
			t.Errorf("valid GraphQL read as a spec: %q", d)
		}
		if !valid { // an entry that is not valid GraphQL would hide a gap in this test
			t.Errorf("test document is not valid GraphQL: %q", d)
		}
		q, err := Load([]byte(d))
		if err != nil || q.Form != "graphql" || q.Doc != d {
			t.Errorf("%q: %+v %v", d, q, err)
		}
	}
}

// The differential: every spelling within maxKeyDistance of a spec key, as a field alias in shorthand and as a bare first key, with
// each of the values that can follow.  A document the GraphQL parser accepts must not be a spec.
func TestNearMissDetectionDifferentialAgainstTheGraphQLParser(t *testing.T) {
	alphabet := "queryvaibnopt"
	var words []string
	for _, w := range validKey {
		words = append(words, w)
		for i := 0; i <= len(w); i++ {
			for _, c := range alphabet {
				words = append(words, w[:i]+string(c)+w[i:]) // an insertion
				if i < len(w) {
					words = append(words, w[:i]+string(c)+w[i+1:]) // a substitution
				}
			}
			if i < len(w) {
				words = append(words, w[:i]+w[i+1:]) // a deletion
			}
			if i+1 < len(w) {
				words = append(words, w[:i]+string(w[i+1])+string(w[i])+w[i+2:]) // a transposition
			}
		}
		words = append(words, strings.ToUpper(w), strings.ToUpper(w[:1])+w[1:])
	}
	values := []string{"projects { id }", "projects", "\"{ a }\"", "[\"{ a }\"]", "{ a: 1 }", "$v", "", ", a", "# c\n a", "...F", "5"}
	detected, valid := 0, 0
	for _, w := range words {
		for _, v := range values {
			for _, doc := range []string{"{ " + w + ": " + v + " }", w + ": " + v, "{\n" + w + ":\n" + v + "\n}", "{ " + w + " : " + v + " }"} {
				d, ok := Detect([]byte(doc)), validGraphQL(doc)
				if d && ok {
					t.Fatalf("valid GraphQL read as a spec: %q", doc)
				}
				if d {
					detected++
				}
				if ok {
					valid++
				}
			}
		}
	}
	if detected < 1000 || valid < 100 {
		t.Fatalf("the differential did not exercise both sides: %d detected, %d valid", detected, valid)
	}
}

// A word that is not near a spec key is not read as one, so an ordinary first key stays with the gate.
func TestFarKeysStayGraphQL(t *testing.T) {
	for _, in := range []string{"foo: 1", "queryxxx: 1", "queries: 1", "q: 1", "qu: 1", "var: 1", "vars: 1", "oper: 1", "op: 1", "paginate: {}", "type: x", "mutation: x", strings.Repeat("query", 4000) + ": x", `{ "": 1 }`} {
		if Detect([]byte(in)) {
			t.Errorf("%q read as a spec", in)
		}
	}
}

func TestPlainScalarsFollowTheCoreSchema(t *testing.T) {
	in := "query: \"{ a }\"\nvariables:\n  " + strings.Join([]string{
		"a: no", "b: yes", "c: on", "d: off", "e: y", "f: 2026-12-11", "g: 0x1f", "h: 0o17", "i: true", "j: ~", "k: \"1\"", "l: 123456789012",
		"m: +5", "n: -0", "o: 9223372036854775807", "p: -9223372036854775808", "q: 1.5", "r: 1e3", "s: .5", "t: \"0123\"", "u: !!str 0123", "v: 1.2.3", "w: 1:30",
		"x: 0b102", "y: 1e-999", "z: [0, -7, 2.5e-3]", "aa: 'x'", "ab: !!int 12", "ac: !!float 12", "ad: !!int '12'",
	}, "\n  ") + "\n"
	q, err := Load([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"no","aa":"x","ab":12,"ac":12,"ad":12,"b":"yes","c":"on","d":"off","e":"y","f":"2026-12-11","g":31,"h":15,"i":true,"j":null,"k":"1","l":123456789012,` +
		`"m":5,"n":0,"o":9223372036854775807,"p":-9223372036854775808,"q":1.5,"r":1000,"s":0.5,"t":"0123","u":"0123","v":"1.2.3","w":"1:30","x":"0b102","y":0,"z":[0,-7,0.0025]}`
	if string(q.Variables) != want {
		t.Errorf("got  %s\nwant %s", q.Variables, want)
	}
}

// A number that the YAML 1.2 core schema does not define, or that does not fit, is refused with a hint to quote it, and the message
// never repeats the text.  Each of these is a different value in at least one other reader.
func TestNumberLikeTextIsRefusedNotRetyped(t *testing.T) {
	big := strings.Repeat("9", 400)
	forms := map[string][]string{
		"outside the int64 range": {"9223372036854775808", "-9223372036854775809", "18446744073709551616", "123456789012345678901234567890", "0x8000000000000000",
			"0x10000000000000000", "0o2000000000000000000000", big, "!!int 99999999999999999999999"},
		"outside the float64 range": {"1e999", "-1e999", "1e99999", "!!float 1e999"},
		"leading zero":              {"0123", "012345670123", "012345678901", "-0123", "+007", "00", "!!int 0123"},
		"does not define":           {"1_000", "1__0", "1_", "0b101", "-0b101", "0B101", "0X1F", "0O17", "-0x1f", "+0x1f", "-0o17", "1_0.5", "!!int 1_000", "!!float 1_000", "!!int 1.5"},
		"NaN and infinity":          {".nan", ".NaN", ".inf", "-.inf", "+.Inf", "!!float .inf"},
	}
	where := []struct{ name, pre, post string }{
		{"variable", "query: x\nvariables: { a: ", " }\n"},
		{"in a list", "query: x\nvariables: { a: [1, ", "] }\n"},
		{"block", "query: x\nvariables:\n  a: ", "\n"},
		{"operation", "query: x\noperation: ", "\n"},
	}
	for want, texts := range forms {
		for _, txt := range texts {
			for _, w := range where {
				in := w.pre + txt + w.post
				_, err := Parse([]byte(in))
				if err == nil {
					t.Errorf("%s %q: accepted", w.name, txt)
					continue
				}
				e := err.(*Error)
				if !strings.Contains(e.Error(), want) {
					t.Errorf("%s %q: %q lacks %q", w.name, txt, e.Error(), want)
				}
				if e.Line == 0 || e.Col == 0 {
					t.Errorf("%s %q: no position: %q", w.name, txt, e.Error())
				}
				if len(txt) > 4 && strings.Contains(e.Error(), strings.TrimPrefix(txt, "!!int ")) {
					t.Errorf("%s %q: the message repeats the text: %q", w.name, txt, e.Error())
				}
			}
		}
	}
	for _, txt := range []string{"0123", "1_000", "0b101", "0X1F", "-0x1f", "1e999", "12345678901234567890123"} { // a number-like text is refused as a key too
		if _, err := Parse([]byte("query: x\nvariables: { " + txt + ": 1 }\n")); err == nil || !strings.Contains(err.Error(), "not a string") {
			t.Errorf("key %q: %v", txt, err)
		}
	}
	// the quoted forms are text and stay exact
	q, err := Parse([]byte("query: x\nvariables: { a: \"0123\", b: '1_000', c: !!str 0b101, d: \"12345678901234567890123\", e: \"1e999\", f: 012345678901x }\n"))
	if err != nil || string(q.Variables) != `{"a":"0123","b":"1_000","c":"0b101","d":"12345678901234567890123","e":"1e999","f":"012345678901x"}` {
		t.Errorf("quoted: %v %s", err, q.Variables)
	}
	// a twelve-digit account number without a leading zero is an integer and stays exact
	q, err = Parse([]byte("query: x\nvariables: { id: 123456789012 }\n"))
	if err != nil || string(q.Variables) != `{"id":123456789012}` {
		t.Errorf("12-digit id: %v %s", err, q.Variables)
	}
}

// The library resolves "!" away: the node for "! 12" is the integer 12.  YAML says the non-specific tag makes it text, so it is refused,
// wherever it stands, at the position of the "!".
func TestNonSpecificTagIsRefused(t *testing.T) {
	cases := []struct {
		name, in  string
		line, col int
	}{
		{"value", "query: x\nvariables: { a: ! 12 }\n", 2, 17},
		{"null", "query: x\nvariables:\n  a: ! null\n", 3, 6},
		{"true", "query: x\nvariables: { a: [1, ! true] }\n", 2, 21},
		{"text", "query: x\nvariables: { a: ! text }\n", 2, 17},
		{"key", "query: x\nvariables: { ! a: 1 }\n", 2, 14},
		{"explicit key", "query: x\nvariables:\n  ? ! 12\n  : 1\n", 3, 5},
		{"quoted", "query: x\nvariables: { a: ! \"12\" }\n", 2, 17},
		{"block scalar", "query: x\nvariables:\n  a: ! |\n    12\n", 3, 6},
		{"collection", "query: x\nvariables: { a: ! [1] }\n", 2, 17},
		{"root", "! { query: x }\n", 1, 1},
		{"verbatim", "query: x\nvariables: { a: !<!> 12 }\n", 2, 17},
		{"on the query", "query: ! x\n", 1, 8},
		{"CRLF", "query: x\r\nvariables:\r\n  a: ! 12\r\n", 3, 6},
		{"CR", "query: x\rvariables:\r  a: ! 12\r", 3, 6},
		{"NEL", "query: x\u0085variables:\u0085  a: ! 12\u0085", 3, 6},
		{"line separator", "query: x\u2028variables:\u2028  a: ! 12\u2028", 3, 6},
		{"paragraph separator", "query: x\u2029variables:\u2029  a: ! 12\u2029", 3, 6},
		{"BOM", "\xEF\xBB\xBFquery: x\nvariables: { a: ! 12 }\n", 2, 17},
		{"wide characters before it", "query: \"é\U0001F600中\"\nvariables: { é: ! 12 }\n", 2, 17},
		{"after a comment", "# ! 12\nquery: x # !\nvariables: { a: ! 12 }\n", 3, 17},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.in))
		e, ok := err.(*Error)
		if !ok || !strings.Contains(e.Msg, "non-specific tag") || e.Line != c.line || e.Col != c.col {
			t.Errorf("%s: %v (want %d:%d)", c.name, err, c.line, c.col)
		}
	}
	// a "!" that is not a tag, and the core tags, are not touched
	q, err := Parse([]byte("query: \"{ a }\" # ! 12\nvariables: { a: \"! 12\", b: x!y, c: !!str 12, \"!\": 1, d: 'a, !b', e: !!int 12 } # !\n"))
	if err != nil || string(q.Variables) != `{"!":1,"a":"! 12","b":"x!y","c":"12","d":"a, !b","e":12}` {
		t.Errorf("not a tag: %v %s", err, q.Variables)
	}
}

// An error carries a position and the name of a known field, never text from the file.
func TestRefusalsDoNotRepeatTheFile(t *testing.T) {
	const s = "SECRET"
	for _, in := range []string{
		"query: x\nvariables: { a: &" + s + "ANCHOR 1 }\n",
		"query: x\nvariables: { a: *" + s + "ALIAS }\n",
		"query: x\nvariables: { a: !" + s + "TAG 1 }\n",
		"query: x\nvariables: { a: !!" + s + "TAG 1 }\n",
		"query: x\nvariables: { a: !!null " + s + "VALUE }\n",
		"query: x\nvariables: { a: !!bool " + s + "VALUE }\n",
		"query: x\nvariables: { a: !!int " + s + "VALUE }\n",
		"query: x\nvariables: { a: !!float " + s + "VALUE }\n",
		"query: x\nvariables: { " + s + "KEY: 1, " + s + "KEY: 2 }\n",
		"query: x\nvariables: { " + s + "KEY: { b: [1, 0123] } }\n",
		"query: x\nvariables: { " + s + "KEY: !" + s + "TAG 1 }\n",
		"query: x\nvariables: { ? [" + s + "KEY] : 1 }\n",
		"query: x\n" + s + "KEY: 1\n",
		"query: x\n" + s + "KEY: 1\nquery: y\n",
		"query: [" + s + "VALUE, 5]\n",
		"query: x\noperation: \"" + s + " VALUE\"\n",
		"query: x\nvariables: " + s + "VALUE\n",
		"{\"query\":\"x\",\"" + s + "KEY\":1}",
		"{\"query\":\"x\",\"variables\":{\"" + s + "KEY\":1,\"" + s + "KEY\":2}}",
		"{\"query\":[\"x\",\"" + s + "VALUE\",5]}",
		"{\"" + s + "KEY\":1}",
		"{\"query\":\"x\",\"variables\":\"" + s + "VALUE\"}",
		"query: x\nvariables: { a: *x ",
		"query: x\n\t" + s + "KEY: 1\n",
		"query: \"x\\" + s + "\"\n",
	} {
		_, err := Parse([]byte(in))
		if err == nil {
			t.Errorf("accepted: %q", in)
			continue
		}
		if strings.Contains(err.Error(), s) {
			t.Errorf("%q: the message repeats the file: %q", in, err.Error())
		}
	}
}

// A file that is valid JSON goes to the strict JSON reader, not the YAML reader, which rejects surrogate-pair escapes, rewrites NEL,
// LS and PS, and re-prints numbers.  The text and the numbers come out exactly as written.
func TestJSONSpecIsReadAsJSONNotYAML(t *testing.T) {
	in := `{"query":"{ a(s: \"\ud83d\ude00\\\u2028\") }","variables":{"emoji":"\ud83d\ude00","ls":"a\u2028b","nel":"a\u0085b","ps":"a\u2029b",` +
		`"f":100.0,"e":1e3,"big":12345678901234567890123,"neg":-0.0,"small":1e-999,"huge":1e999,"id":123456789012,"del":"\u007f"},"operation":"X"}`
	q, err := Load([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if q.Form != "json" || q.Operation != "X" || q.Doc != "{ a(s: \"\U0001F600\\\u2028\") }" {
		t.Errorf("form %q operation %q doc %q", q.Form, q.Operation, q.Doc)
	}
	want := `{"big":12345678901234567890123,"del":"\u007f","e":1e3,"emoji":"\ud83d\ude00","f":100.0,"huge":1e999,"id":123456789012,"ls":"a\u2028b","neg":-0.0,` +
		`"nel":"a\u0085b","ps":"a\u2029b","small":1e-999}` // the variables come out ASCII-escaped, the numbers as written
	if string(q.Variables) != want {
		t.Errorf("got  %s\nwant %s", q.Variables, want)
	}
	// characters that the YAML reader treats as line breaks, or refuses, stay in the string
	raw := "{\"query\":\"{ a }\",\"variables\":{\"s\":\"a\xe2\x80\xa8b\xc2\x85c\xe2\x80\xa9d\x7fe\"}}"
	q, err = Load([]byte(raw))
	if err != nil || q.Form != "json" || string(q.Variables) != `{"s":"a\u2028b\u0085c\u2029d\u007fe"}` {
		t.Errorf("raw: %v %+v", err, q)
	}
	// a BOM and white space around the object do not turn it into YAML; KYAML with its trailing commas is still YAML
	for name, c := range map[string]struct{ in, form string }{
		"bom":        {"\xEF\xBB\xBF" + jsonSpec, "json"},
		"white":      {"\n\t  " + jsonSpec + " \r\n\n", "json"},
		"quoted key": {`{ "query" : "x" }`, "json"},
		"trailing":   {`{ "query": "x", }`, "yaml"},
		"unquoted":   {`{ query: "x" }`, "yaml"},
		"flow":       {"---\n" + jsonSpec, "yaml"},
	} {
		q, err := Load([]byte(c.in))
		if err != nil || q.Form != c.form {
			t.Errorf("%s: %+v %v", name, q, err)
		}
	}
}

func TestJSONSpecRefusals(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"duplicate", `{"query":"a","query":"b"}`, "duplicate key"},
		{"nested duplicate", `{"query":"a","variables":{"x":{"y":1,"y":2}}}`, "duplicate key"},
		{"nesting", `{"query":"x","variables":` + strings.Repeat(`{"a":`, MaxDepth) + `1` + strings.Repeat(`}`, MaxDepth) + `}`, "nesting deeper"},
		{"variables nesting", `{"query":"x","variables":` + strings.Repeat(`{"a":`, 17) + `1` + strings.Repeat(`}`, 17) + `}`, "variables: nested deeper than 16"},
		{"a list", `[{"query":"x"}]`, "not a mapping"},
		{"a string", `"query"`, "not a mapping"},
		{"unknown field", `{"query":"x","limit":5}`, "unknown field (valid: query, variables, operation)"},
		{"misspelt field", `{"query":"x","variabels":{}}`, `did you mean "variables"?`},
		{"missing query", `{"variables":{}}`, "missing field query"},
		{"query a number", `{"query":5}`, "query: must be a string"},
		{"query list with a number", `{"query":["a",5]}`, "query[1]: must be a string"},
		{"empty query", `{"query":"  "}`, "query: is empty"},
		{"variables a list", `{"query":"x","variables":[1]}`, "variables: must be a mapping"},
		{"operation not a name", `{"query":"x","operation":"a b"}`, "operation: must be a GraphQL name"},
		{"invalid UTF-8", "{\"query\":\"x\xff\"}", "not valid JSON in UTF-8"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.ContainsAny(err.Error(), "\n\r") {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// the same file always gets the same refusal, whatever order the map is walked in
	for i := 0; i < 20; i++ {
		if _, err := Parse([]byte(`{"b":1,"a":2,"query":"x","c":3}`)); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatal(err)
		}
	}
}

func TestLoadRefusesALargeFileItself(t *testing.T) {
	for name, in := range map[string]string{
		"graphql": "{ a }" + strings.Repeat(" ", MaxBytes),
		"spec":    "query: x" + strings.Repeat(" ", MaxBytes),
	} {
		if _, err := Load([]byte(in)); err == nil || !err.(*Error).Limit || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if q, err := Load([]byte("{ a }" + strings.Repeat(" ", MaxBytes-5))); err != nil || q.Form != "graphql" {
		t.Errorf("at the cap: %v", err)
	}
}

// pos is the text whose first occurrence marks the expected line and column.
func TestRefusals(t *testing.T) {
	deep := strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1)
	lol := "query: x\nvariables:\n  a: &a [x, x, x]\n  b: &b [*a, *a, *a]\n  c: &c [*b, *b, *b]\n"
	cases := []struct{ name, in, pos, want string }{
		{"anchor", "query: \"{ a }\"\nvariables:\n  a: &x 1\n", "&x", "variables: anchor"},
		{"alias", "query: \"{ a }\"\nvariables:\n  a: &x 1\n  b: *x\n", "&x", "anchor"},
		{"billion laughs", lol, "&a", "variables: anchor"},
		{"alias without an anchor", "query: \"{ a }\"\nvariables: { a: *x }\n", "", "unknown anchor"},
		{"merge key", "query: \"{ a }\"\nvariables:\n  <<: { a: 1 }\n", "<<", "merge key"},
		{"custom tag", "query: !secret \"{ a }\"\n", "!secret", "tag"},
		{"set tag", "query: \"x\"\nvariables: !!set { a }\n", "!!set", "tag"},
		{"timestamp tag", "query: \"x\"\nvariables: { a: !!timestamp 2026-12-11 }\n", "!!timestamp", "tag"},
		{"tag does not match", "query: \"x\"\nvariables: !!seq { a: 1 }\n", "!!seq", "does not match"},
		{"duplicate key", "query: \"{ a }\"\nvariables:\n  filterBy:\n    severity: 1\n    severity: 2\n", "severity: 2", "variables: duplicate key; keep one"},
		{"duplicate top key", "query: \"a\"\nquery: \"b\"\n", `query: "b"`, "duplicate key; keep one"},
		{"duplicate quoted and bare", "{ query: \"a\", \"query\": \"b\" }", `"query": "b"`, "duplicate key"},
		{"integer key", "query: \"x\"\nvariables:\n  1: a\n", "1: a", "not a string"},
		{"bool key", "query: \"x\"\nvariables:\n  true: a\n", "true: a", "not a string"},
		{"null key", "query: \"x\"\nvariables:\n  null: a\n", "null: a", "not a string"},
		{"mapping key", "query: \"x\"\nvariables:\n  ? { a: 1 }\n  : b\n", "{ a: 1 }", "mapping or a list"},
		{"NaN", "query: \"x\"\nvariables: { a: .nan }\n", ".nan", "variables: NaN and infinity"},
		{"infinity", "query: \"x\"\nvariables: { a: -.inf }\n", "-.inf", "variables: NaN and infinity"},
		{"int over int64", "query: \"x\"\nvariables: { a: 9223372036854775808 }\n", "9223372036854775808", "variables: integer outside the int64 range; write it in double quotes"},
		{"second document", "query: \"a\"\n---\nquery: \"b\"\n", "---", "one query per call"},
		{"stream of empty documents", "---\nquery: a\n---\n", "", "one query per call"},
		{"nesting", "query: \"x\"\nvariables: { a: " + deep + " }\n", "", "nesting deeper"},
		{"empty document", "---\n", "", "not a mapping"},
		{"only a comment", "# nothing\n", "", "empty file"},
		{"top level list", "- a\n", "- a", "not a mapping"},
		{"top level scalar", "---\nhello\n", "hello", "not a mapping"},
		{"unknown field with a suggestion", "querry: \"{ a }\"\n", "querry", `unknown field (valid: query, variables, operation); did you mean "query"?`},
		{"unknown field without one", "{ query: \"x\", limit: 5 }", "limit", `unknown field (valid: query, variables, operation)`},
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

// Shapes at the size cap that touch the new work per node: the number patterns, the "!" position lookup after a multi-byte character, and the
// JSON reader.  Each has to finish quickly; a position lookup that counted characters from the start of the line for every node would not.
func TestShapesAtTheCapStayFast(t *testing.T) {
	fill := func(prefix, unit, suffix string) string {
		return prefix + strings.Repeat(unit, (MaxBytes-len(prefix)-len(suffix))/len(unit)) + suffix
	}
	keys := func(prefix, sep string) string { // as many different keys as fit
		var b strings.Builder
		b.WriteString(prefix)
		for i := 0; b.Len() < MaxBytes-20; i++ {
			b.WriteString("  k" + strconv.Itoa(i) + ": 1" + sep)
		}
		return b.String()
	}
	shapes := map[string]string{
		"ints after a bang": fill("# !\nquery: x\nvariables: { a: [", "12345,", "0] }"),
		"floats":            fill("query: x\nvariables: { a: [", "1.5e3,", "0] }"),
		"wide line":         fill("# é\U0001F600\nquery: x\nvariables: { a: [", "\"é\",", "\"\"] } # !"),
		"hex and octal":     fill("query: x\nvariables: { a: [", "0x1f,0o17,", "0] }"),
		"many keys":         keys("# !\nquery: x\nvariables:\n", "\n"),
		"many keys, CR":     keys("# !\rquery: x\rvariables:\r", "\r"),
		"json numbers":      fill(`{"query":"x","variables":{"a":[`, "123456789012,", `0]}}`),
		"json wide":         fill(`{"query":"x","variables":{"a":[`, "\"é\",", `""]}}`),
	}
	for name, in := range shapes {
		start := time.Now()
		_, err := Parse([]byte(in))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v", name, d)
		}
		if err != nil && !strings.Contains(err.Error(), "variables") { // nesting or size of variables, never a failure of the walk itself
			t.Errorf("%s: %v", name, err)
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
	"querry: \"{ a }\"", "{ quer: a }", "{ quer: , a }", "{ Querry: \"x\" }", "varibles: { a: 1 }", "opration: X", "{ quer: # c\n a }", "qeury: x",
	"query: x\nvariables: { a: ! 12, b: 0123, c: 1_000, d: 0x1F, e: 1e999 }", "{\"query\":\"x\",\"variables\":{\"s\":\"x\",\"n\":1e999}}",
}

// FuzzQuerySpec runs the whole path of a query file: detection, the YAML reader, the strict decode and the read-only gate.
func FuzzQuerySpec(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) <= MaxBytes && Detect(in) && utf8.Valid(in) && validGraphQL(string(in)) {
			t.Fatalf("valid GraphQL read as a spec: %q", in) // the detection differential
		}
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
