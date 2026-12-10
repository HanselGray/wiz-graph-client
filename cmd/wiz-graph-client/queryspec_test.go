// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

const (
	kyamlQuery = "---\n{\n  query: [\n    \"query Issues($first: Int, $f: String) {\",\n    \"  issuesV2(first: $first) { totalCount }\",\n    \"}\",\n  ],\n  variables: { first: 5, f: \"no\", },\n  operation: \"Issues\",\n}\n"
	blockQuery = "query: |\n  query Issues($first: Int, $f: String) {\n    issuesV2(first: $first) { totalCount }\n  }\nvariables:\n  first: 5\n  f: \"no\"\noperation: Issues\n"
	jsonQuery  = `{"query":"query Issues($first: Int, $f: String) {\n  issuesV2(first: $first) { totalCount }\n}","variables":{"first":5,"f":"no"},"operation":"Issues"}`
)

type checkLine struct {
	Input         string          `json:"input"`
	Operation     string          `json:"operation"`
	VariableNames []string        `json:"variable_names"`
	Query         string          `json:"query"`
	Variables     json.RawMessage `json:"variables"`
}

// --check reads every form, names what it found on one line, needs no login and opens no connection.
func TestQueryCheckIsOfflineAndNamesTheFormOperationAndVariables(t *testing.T) {
	clean(t)
	e := setup(t) // no token cache: a send would fail with AUTH_REQUIRED
	for _, c := range []struct{ name, in, form, op, names string }{
		{"graphql", "query Issues($first: Int) { issuesV2(first: $first) { totalCount } }", "graphql", "Issues", ""},
		{"graphql shorthand", "{ projects(first: 1) { nodes { id } } }", "graphql", "", ""},
		{"graphql alias named query", "{ query: projects { id } }", "graphql", "", ""},
		{"kyaml", kyamlQuery, "yaml", "Issues", "f,first"},
		{"block yaml", blockQuery, "yaml", "Issues", "f,first"},
		{"json", jsonQuery, "json", "Issues", "f,first"},
	} {
		st, out, errs := do(t, c.in, "query", "-f", "-", "--check")
		if st != 0 || errs != "" || strings.Count(out, "\n") != 1 {
			t.Errorf("%s: %d %q %q", c.name, st, out, errs)
			continue
		}
		var l checkLine
		if err := json.Unmarshal([]byte(out), &l); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if l.Input != c.form || l.Operation != c.op || strings.Join(l.VariableNames, ",") != c.names || !strings.Contains(l.Query, "{") {
			t.Errorf("%s: %+v", c.name, l)
		}
		for _, r := range out[:len(out)-1] {
			if r < 0x20 || r > 0x7e {
				t.Errorf("%s: raw character %U", c.name, r)
			}
		}
	}
	if len(e.f.Requests()) != 0 || len(e.f.Connects()) != 0 {
		t.Fatalf("--check touched the network: %v %v", e.f.Requests(), e.f.Connects())
	}
	// the gate still decides: a mutation in a spec is refused by --check
	if st, out, errs := do(t, `{ query: "mutation { x }" }`, "query", "-f", "-", "--check"); st != 3 || out != "" || !strings.Contains(errs, "READ_ONLY_REFUSED") {
		t.Errorf("%d %q %q", st, out, errs)
	}
}

// A spec is sent as its query and variables, whatever the form.
func TestSpecFilesAreSentAsQueryAndVariables(t *testing.T) {
	clean(t)
	for _, in := range []string{kyamlQuery, blockQuery, jsonQuery} {
		e := setup(t)
		e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
		var got struct {
			Query         string
			Variables     map[string]any
			OperationName *string
		}
		e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &got)
			testutil.JSON(w, 200, map[string]any{"data": map[string]any{"issuesV2": map[string]any{"totalCount": 3}}})
		})
		st, out, errs := do(t, in, "query", "-f", "-", "--compact")
		if st != 0 || errs != "" || out != `{"issuesV2":{"totalCount":3}}`+"\n" {
			t.Fatalf("%d %q %q", st, out, errs)
		}
		if !strings.HasPrefix(got.Query, "query Issues($first: Int, $f: String) {\n") || got.Variables["first"] != float64(5) || got.Variables["f"] != "no" ||
			got.OperationName == nil || *got.OperationName != "Issues" {
			t.Errorf("%+v", got)
		}
	}
}

func TestSpecRefusalsAreOneLineWithPositionAndPath(t *testing.T) {
	clean(t)
	setup(t)
	for _, c := range []struct{ in, want string }{
		{"query: \"{ a }\"\nvariabels: {}\n", `query: stdin:2:1: unknown field "variabels" (valid: query, variables, operation); did you mean "variables"?`},
		{"query: x\nvariables:\n  a: &x 1\n", "query: stdin:3:6: variables.a: anchor"},
		{"query: x\nvariables:\n  f:\n    severity: 1\n    severity: 2\n", `query: stdin:5:5: variables.f: duplicate key "severity"`},
		{"query: x\n---\nquery: y\n", "one query per call"},
		{`{ "query": "x", "variables": [] }`, "query: stdin:1:30: variables: must be a mapping"},
	} {
		st, out, errs := do(t, c.in, "query", "-f", "-", "--check")
		if st != 2 || out != "" || !strings.HasPrefix(errs, "wiz-graph-client: USAGE: ") || !strings.Contains(errs, c.want) || strings.Count(errs, "\n") != 1 {
			t.Errorf("%q: %d %q %q", c.in, st, out, errs)
		}
	}
	big := "query: \"" + strings.Repeat("x", 300*1024) + "\"\n"
	if st, _, errs := do(t, big, "query", "-f", "-", "--check"); st != 13 || !strings.Contains(errs, "LIMIT_EXCEEDED") {
		t.Errorf("%d %q", st, errs[:min(len(errs), 120)])
	}
}

// Variables in the file and --vars are never merged.
func TestVariablesInTheFileAndVarsFlagConflict(t *testing.T) {
	clean(t)
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("Q", "https://api.us17.app.wiz.io/graphql"))
	st, out, errs := do(t, kyamlQuery, "query", "-f", "-", "--vars", "v.json", "--check")
	if st != 2 || out != "" || !strings.Contains(errs, "the file sets variables and --vars is given too; keep one") {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	st, _, errs = do(t, kyamlQuery, "query", "-f", "-", "--op", "Issues", "--check")
	if st != 2 || !strings.Contains(errs, "the file sets operation and --op is given too") {
		t.Fatalf("%d %q", st, errs)
	}
	if len(e.f.Requests()) != 0 {
		t.Fatal("a request was sent")
	}
}
