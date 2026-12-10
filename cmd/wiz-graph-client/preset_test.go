// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/preset"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

// sent is one request the fake Wiz received.
type sent struct {
	Query     string
	Variables map[string]any
}

// presetWiz serves total records for whichever list query it is asked, in pages of the size and from the cursor the request names.
type presetWiz struct {
	mu    sync.Mutex
	reqs  []sent
	total int
	node  func(root string, i int) string
	fail  func(call int) bool
}

var roots = map[string]string{
	"issues": "issuesV2", "vulns": "vulnerabilityFindings", "accounts": "cloudAccounts", "projects": "projects",
	"clusters": "cloudResourcesV2", "resource": "cloudResourcesV2", "graph-search": "graphSearch",
}

func (p *presetWiz) install(t *testing.T) *env {
	t.Helper()
	e := setup(t)
	e.h.WriteCache(t, testutil.GoodCache("P", "https://api.us17.app.wiz.io/graphql"))
	e.f.Handle(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Query     string
			Variables map[string]any
		}
		if err := json.Unmarshal(b, &req); err != nil {
			t.Errorf("request body is not JSON: %v", err)
		}
		p.mu.Lock()
		p.reqs = append(p.reqs, sent{req.Query, req.Variables})
		call := len(p.reqs)
		p.mu.Unlock()
		if p.fail != nil && p.fail(call) {
			testutil.JSON(w, 400, map[string]any{"errors": []any{map[string]any{"message": "Field 'bogus' is not defined"}}})
			return
		}
		root := ""
		for _, r := range roots {
			if strings.Contains(req.Query, "{"+r+"(") {
				root = r
			}
		}
		first, _ := req.Variables["first"].(float64)
		after, _ := req.Variables["after"].(string)
		off, _ := strconv.Atoi(strings.TrimPrefix(after, "c"))
		end := min(off+int(first), p.total)
		var nodes []string
		for i := off; i < end; i++ {
			if p.node != nil {
				nodes = append(nodes, p.node(root, i))
			} else if root == "graphSearch" {
				nodes = append(nodes, `{"entities":[{"id":"e`+strconv.Itoa(i)+`","name":"n","type":"BUCKET"}]}`)
			} else {
				nodes = append(nodes, `{"id":"n`+strconv.Itoa(i)+`"}`)
			}
		}
		body := `{"data":{"` + root + `":{"totalCount":` + strconv.Itoa(p.total) + `,"maxCountReached":false,"pageInfo":{"hasNextPage":` +
			strconv.FormatBool(end < p.total) + `,"endCursor":"c` + strconv.Itoa(end) + `"},"nodes":[` + strings.Join(nodes, ",") + `]}}}`
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	return e
}

func (p *presetWiz) last(t *testing.T) sent {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reqs) == 0 {
		t.Fatal("no request reached the fake")
	}
	return p.reqs[len(p.reqs)-1]
}

func varsJSON(s sent) string {
	b, _ := json.Marshal(s.Variables)
	return string(b)
}

// Every preset, driven through the command line: the filter flags reach the variables, the document is the fixed shape, and the
// output is the documented envelope.
func TestEveryPresetCommandSendsItsFilterAsVariablesAndPrintsTheEnvelope(t *testing.T) {
	clean(t)
	uuid := "1b4e2f5c-0a77-4c2e-9d61-3f0e8a2b7c10"
	cases := []struct {
		args    []string
		vars    string
		inQuery string
	}{
		{[]string{"issues", "--severity", "critical", "--project", "p1"}, `{"filterBy":{"project":["p1"],"severity":["CRITICAL"],"status":["OPEN","IN_PROGRESS"]},"first":50,"orderBy":{"direction":"DESC","field":"SEVERITY"}}`, "issuesV2(first:$first"},
		{[]string{"issues", "--status", "any"}, `{"first":50,"orderBy":{"direction":"DESC","field":"SEVERITY"}}`, "sourceRules{name}"},
		{[]string{"vulns", "--cve", "cve-2021-44228", "--has-fix", "true"}, `{"filterBy":{"hasFix":true,"status":["OPEN","IN_PROGRESS"],"vulnerabilityExternalIdV2":{"equals":["CVE-2021-44228"]}},"first":50}`, "vulnerabilityFindings(first:$first"},
		{[]string{"accounts", "--cloud", "aws", "--search", "prod"}, `{"filterBy":{"cloudProvider":["AWS"],"search":["prod"]},"first":50}`, "cloudAccounts(first:$first"},
		{[]string{"projects", "--search", "x"}, `{"filterBy":{"search":"x"},"first":50}`, "projects(first:$first"},
		{[]string{"clusters", "--cloud", "gcp"}, `{"filterBy":{"cloudPlatform":{"equals":["GCP"]},"type":{"equals":["KUBERNETES_CLUSTER"]}},"first":50}`, "cloudResourcesV2(first:$first"},
		{[]string{"resource", "--id", uuid, "--type", "bucket"}, `{"filterBy":{"id":{"equals":["` + uuid + `"]},"type":{"equals":["BUCKET"]}},"first":50}`, "cloudResourcesV2(first:$first"},
		{[]string{"graph-search", "--type", "bucket", "--where", "isPublic:EQUALS:true"}, `{"first":50,"query":{"select":true,"type":["BUCKET"],"where":{"isPublic":{"EQUALS":true}}}}`, "nodes{entities{id name type}}"},
	}
	for _, c := range cases {
		w := &presetWiz{total: 3}
		w.install(t)
		st, out, errs := do(t, "", c.args...)
		if st != 0 || errs != "" {
			t.Fatalf("%v: %d %q", c.args, st, errs)
		}
		got := w.last(t)
		if varsJSON(got) != c.vars || !strings.Contains(got.Query, c.inQuery) {
			t.Errorf("%v\n vars  %s\n query %s", c.args, varsJSON(got), got.Query)
		}
		var env struct {
			Total, Returned int
			More            bool
			Nodes           []map[string]any
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil || env.Total != 3 || env.Returned != 3 || env.More || len(env.Nodes) != 3 || strings.Count(out, "\n") != 1 {
			t.Errorf("%v: %v %q", c.args, err, out)
		}
		if strings.Contains(got.Query, "uuid") || strings.Contains(got.Query, "p1") && c.args[0] == "issues" {
			t.Errorf("a flag value is in the query text: %s", got.Query)
		}
	}
}

func TestPresetFormatsAndCount(t *testing.T) {
	clean(t)
	w := &presetWiz{total: 120, node: func(root string, i int) string {
		return `{"id":"n` + strconv.Itoa(i) + `","name":"a\tb","slug":"s","businessUnit":null,"archived":false,"cloudAccountCount":2}`
	}}
	w.install(t)
	st, out, errs := do(t, "", "projects", "--format", "jsonl", "--first", "2")
	if st != 0 || out != `{"id":"n0","name":"a\tb","slug":"s","businessUnit":null,"archived":false,"cloudAccountCount":2}`+"\n"+
		`{"id":"n1","name":"a\tb","slug":"s","businessUnit":null,"archived":false,"cloudAccountCount":2}`+"\n" ||
		errs != "wiz-graph-client: NOTE: returned 2 of 120; use --first or --all for more\n" {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	st, out, errs = do(t, "", "projects", "--format", "tsv", "--first", "2", "--fields", "id,name,archived")
	if st != 0 || out != "id\tname\tarchived\nn0\ta\\x09b\tfalse\nn1\ta\\x09b\tfalse\n" || !strings.Contains(errs, "NOTE") {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	if got := w.last(t); !strings.Contains(got.Query, "nodes{id name archived}") {
		t.Fatal(got.Query)
	}
	st, out, errs = do(t, "", "projects", "--count")
	if st != 0 || out != "120\n" || errs != "" {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	got := w.last(t)
	if strings.Contains(got.Query, "nodes") || got.Variables["first"] != nil || !strings.Contains(got.Query, "first:1") {
		t.Fatalf("%+v", got)
	}
}

func TestAllPagesWith500RecordsAtATimeAndPassesTheCursorInAVariable(t *testing.T) {
	clean(t)
	w := &presetWiz{total: 1100}
	w.install(t)
	st, out, errs := do(t, "", "projects", "--all", "--format", "jsonl")
	if st != 0 || errs != "" || strings.Count(out, "\n") != 1100 || len(w.reqs) != 3 {
		t.Fatalf("%d %q %d requests", st, errs, len(w.reqs))
	}
	for i, want := range []string{`{"first":500}`, `{"after":"c500","first":500}`, `{"after":"c1000","first":500}`} {
		if got := varsJSON(w.reqs[i]); got != want {
			t.Errorf("page %d variables %s, want %s", i+1, got, want)
		}
		if strings.Contains(w.reqs[i].Query, "c500") {
			t.Error("the cursor is in the query text")
		}
	}
	// --first above one page also pages
	w2 := &presetWiz{total: 700}
	w2.install(t)
	st, out, _ = do(t, "", "projects", "--first", "600")
	var env struct{ Returned int }
	if err := json.Unmarshal([]byte(out), &env); st != 0 || err != nil || env.Returned != 600 || len(w2.reqs) != 2 || varsJSON(w2.reqs[1]) != `{"after":"c500","first":100}` {
		t.Fatalf("%d %v %d %v", st, err, env.Returned, w2.reqs)
	}
}

func TestACursorThatStopsAdvancingEndsTheCommandWithANote(t *testing.T) {
	clean(t)
	w := &presetWiz{total: 5000}
	e := w.install(t)
	e.f.Handle(func(rw http.ResponseWriter, r *http.Request) {
		testutil.JSON(rw, 200, map[string]any{"data": map[string]any{"projects": map[string]any{"totalCount": 5000,
			"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "stuck"}, "nodes": []any{map[string]any{"id": "a"}}}}})
	})
	st, out, errs := do(t, "", "projects", "--all")
	var env struct {
		Returned int
		More     bool
	}
	if err := json.Unmarshal([]byte(out), &env); st != 0 || err != nil || !env.More || env.Returned != 2 || !strings.Contains(errs, "does not advance") {
		t.Fatalf("%d %v %q %q", st, err, out, errs)
	}
}

func TestPresetChecksPrintTheQueryWithoutLoginOrNetwork(t *testing.T) {
	clean(t)
	e := setup(t) // no token cache at all
	for _, name := range []string{"issues", "vulns", "accounts", "projects", "clusters", "resource", "graph-search"} {
		args := []string{name, "--check"}
		if name == "graph-search" {
			args = append(args, "--type", "BUCKET")
		}
		st, out, errs := do(t, "", args...)
		var doc struct {
			Query     string
			Variables map[string]any
		}
		if err := json.Unmarshal([]byte(out), &doc); st != 0 || errs != "" || err != nil || strings.Count(out, "\n") != 1 ||
			!strings.HasPrefix(doc.Query, "query Wgc") || doc.Variables["first"] != float64(50) {
			t.Errorf("%s: %d %v %q %q", name, st, err, out, errs)
		}
	}
	st, out, _ := do(t, "", "issues", "--check", "--count")
	if st != 0 || strings.Contains(out, "nodes") || !strings.Contains(out, "first:1") {
		t.Fatalf("%d %q", st, out)
	}
	st, out, _ = do(t, "", "vulns", "--check", "--all", "--fields", "name")
	if st != 0 || !strings.Contains(out, `\"first\"`) && !strings.Contains(out, `"first":500`) {
		t.Fatalf("%d %q", st, out)
	}
	if len(e.f.Requests()) != 0 || len(e.f.Connects()) != 0 {
		t.Fatalf("--check touched the network: %v", e.f.Connects())
	}
	// a bad value still fails before anything is built
	if st, _, errs := do(t, "", "issues", "--check", "--severity", "x"); st != 2 || !strings.Contains(errs, "valid: INFORMATIONAL") {
		t.Fatalf("%d %q", st, errs)
	}
}

func TestPresetUsageErrorsAreOneLineAndListTheFix(t *testing.T) {
	clean(t)
	setup(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"issues", "--severity", "urgent"}, "issues: --severity: unknown value urgent; valid: INFORMATIONAL LOW MEDIUM HIGH CRITICAL. usage: wiz-graph-client issues [flags]"},
		{[]string{"issues", "--fields", "nope"}, "--fields: unknown field nope; valid: id severity status"},
		{[]string{"issues", "--format", "xml"}, "--format must be one of json jsonl tsv"},
		{[]string{"issues", "--first", "0"}, "--first must be from 1 to 100000"},
		{[]string{"issues", "--first", "100001"}, "--first must be from 1 to 100000"},
		{[]string{"issues", "--first", "x"}, "bad flag value"},
		{[]string{"issues", "--all", "--first", "5"}, "--all and --first exclude each other"},
		{[]string{"issues", "--count", "--all"}, "--count prints only the total; drop --all"},
		{[]string{"issues", "--count", "--fields", "id"}, "drop --fields"},
		{[]string{"issues", "--count", "--format", "json"}, "drop --format"},
		{[]string{"issues", "--count", "--first", "3"}, "drop --first"},
		{[]string{"issues", "--project", ""}, "--project needs a non-empty value"},
		{[]string{"issues", "--fields", ""}, "--fields needs a non-empty value"},
		{[]string{"issues", "--bogus"}, "unknown flag --bogus; valid flags: --severity --status"},
		{[]string{"issues", "extra"}, "unexpected argument extra"},
		{[]string{"vulns", "--asset-contains", "a"}, "--asset-contains: needs 2 characters or more"},
		{[]string{"resource", "--id", "abc"}, "--id: bad value abc; expected a UUID"},
		{[]string{"graph-search"}, "--type is required. usage: wiz-graph-client graph-search --type <types> [flags]"},
		{[]string{"graph-search", "--type", "AA,BB"}, "takes exactly one entity type"},
		{[]string{"graph-search", "--type", "BUCKET", "--where", "x"}, "expected prop:OP:value, got x"},
		{[]string{"accounts", "--cloud", "mars"}, "valid: AWS Azure GCP"},
	}
	for _, c := range cases {
		st, out, errs := do(t, "", c.args...)
		if st != 2 || out != "" || strings.Count(errs, "\n") != 1 || !strings.HasPrefix(errs, "wiz-graph-client: USAGE: ") || !strings.Contains(errs, c.want) {
			t.Errorf("%v: %d %q %q", c.args, st, out, errs)
		}
	}
}

func TestPresetFailuresKeepTheErrorLineAndPrintNoData(t *testing.T) {
	clean(t)
	w := &presetWiz{total: 3, fail: func(int) bool { return true }}
	w.install(t)
	st, out, errs := do(t, "", "issues")
	if st != wizerr.ExitStatus(wizerr.HTTPError) || out != "" || !strings.Contains(errs, "Field 'bogus' is not defined") || strings.Count(errs, "\n") != 1 {
		t.Fatalf("%d %q %q", st, out, errs)
	}
	// no token: the command asks for a login instead of printing data
	clean(t)
	setup(t)
	if st, out, errs := do(t, "", "projects"); st == 0 || out != "" || !strings.Contains(errs, "wiz-graph-client: ") {
		t.Fatalf("%d %q %q", st, out, errs)
	}
}

// The command table of every preset and its help come from the preset package, so the flags and the fields cannot drift apart.
func TestPresetHelpListsEveryFlagAndFieldOfThePresetPackage(t *testing.T) {
	clean(t)
	setup(t)
	for _, d := range preset.All() {
		st, out, errs := do(t, "", "help", d.Name, "--json")
		var doc struct {
			Commands []struct {
				Name   string
				Groups []string
				Flags  []struct {
					Name     string
					Required bool
				}
				Fields []struct {
					Name    string
					Default bool
				}
			}
			FlagGroups map[string][]struct{ Name string } `json:"flag_groups"`
		}
		if err := json.Unmarshal([]byte(out), &doc); st != 0 || errs != "" || err != nil || len(doc.Commands) != 1 {
			t.Fatalf("%s: %d %v %q", d.Name, st, err, errs)
		}
		c := doc.Commands[0]
		if len(c.Flags) != len(d.Flags) || len(c.Fields) != len(d.Fields) || strings.Join(c.Groups, ",") != "net,preset" {
			t.Errorf("%s: %d flags, %d fields, groups %v", d.Name, len(c.Flags), len(c.Fields), c.Groups)
		}
		for i, f := range c.Fields {
			if f.Name != d.Fields[i].Name || f.Default != d.Fields[i].Default {
				t.Errorf("%s field %d: %+v", d.Name, i, f)
			}
		}
		if len(doc.FlagGroups["preset"]) != len(preset.CommonFlags) {
			t.Errorf("preset flag group: %v", doc.FlagGroups["preset"])
		}
		_, text, _ := do(t, "", "help", d.Name)
		if !strings.Contains(text, "\nfields: ") || !strings.Contains(text, "--check") || !strings.Contains(text, "--first <int>") {
			t.Errorf("%s: help text lacks the fields or the common flags: %q", d.Name, text)
		}
	}
	// the budget of the overview, with the seven presets in it
	if n := len(helpText("")); n > 1400 {
		t.Errorf("overview is %d bytes", n)
	}
}
