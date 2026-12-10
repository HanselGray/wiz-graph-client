// SPDX-License-Identifier: Apache-2.0

package preset

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

// server is a fake Wiz connection over n records named n0, n1 and so on.  Cursors are c<offset>.
type server struct {
	root   string
	n      int
	sizes  []int
	afters []string
	fail   map[int]error // request number (1-based) to error
	cursor func(offset int) string
	capped bool
	node   func(i int) string
	extra  int // extra nodes returned beyond the requested size
}

func (s *server) send(doc string, vars json.RawMessage) (json.RawMessage, error) {
	var v struct {
		First int    `json:"first"`
		After string `json:"after"`
	}
	_ = json.Unmarshal(vars, &v)
	call := len(s.sizes) + 1
	s.sizes = append(s.sizes, v.First)
	s.afters = append(s.afters, v.After)
	if err := s.fail[call]; err != nil {
		return nil, err
	}
	off := 0
	if v.After != "" {
		off, _ = strconv.Atoi(strings.TrimPrefix(v.After, "c"))
	}
	end := min(off+v.First+s.extra, s.n)
	var nodes []string
	for i := off; i < end; i++ {
		if s.node != nil {
			nodes = append(nodes, s.node(i))
		} else {
			nodes = append(nodes, `{"id":"n`+strconv.Itoa(i)+`"}`)
		}
	}
	cur := "c" + strconv.Itoa(end)
	if s.cursor != nil {
		cur = s.cursor(end)
	}
	body := `{"` + s.root + `":{"totalCount":` + strconv.Itoa(s.n) + `,"maxCountReached":` + strconv.FormatBool(s.capped) +
		`,"pageInfo":{"hasNextPage":` + strconv.FormatBool(end < s.n) + `,"endCursor":"` + cur + `"},"nodes":[` + strings.Join(nodes, ",") + `]}}`
	return json.RawMessage(body), nil
}

func run(t *testing.T, name string, params Params, s *server, o Options) (out, note string, err error) {
	t.Helper()
	pl, berr := Build(name, params, nil)
	if berr != nil {
		t.Fatal(berr)
	}
	var ob, nb bytes.Buffer
	err = pl.Run(s.send, o, &ob, &nb)
	return ob.String(), nb.String(), err
}

type result struct {
	Total    int               `json:"total"`
	Capped   bool              `json:"capped"`
	Nodes    []json.RawMessage `json:"nodes"`
	Returned int               `json:"returned"`
	More     bool              `json:"more"`
	Error    string            `json:"error"`
}

func parse(t *testing.T, out string) result {
	t.Helper()
	var r result
	if err := json.Unmarshal([]byte(out), &r); err != nil || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "}\n") {
		t.Fatalf("not one JSON document: %v %q", err, out)
	}
	return r
}

func TestFirstReturnsThatManyAndSaysMoreExist(t *testing.T) {
	s := &server{root: "projects", n: 1200}
	out, note, err := run(t, "projects", nil, s, Options{First: 50, Format: "json"})
	r := parse(t, out)
	if err != nil || note != "" || r.Total != 1200 || r.Returned != 50 || len(r.Nodes) != 50 || !r.More || len(s.sizes) != 1 || s.sizes[0] != 50 {
		t.Fatalf("%v %q %+v %v", err, note, r, s.sizes)
	}
	if !strings.HasPrefix(out, `{"total":1200,"nodes":[{"id":"n0"},{"id":"n1"}`) {
		t.Fatal(out[:60])
	}
}

func TestFirstAboveOnePageFetchesPagesOfAtMost500(t *testing.T) {
	s := &server{root: "projects", n: 1200}
	out, _, err := run(t, "projects", nil, s, Options{First: 1200, Format: "json"})
	r := parse(t, out)
	if err != nil || r.Returned != 1200 || r.More || len(r.Nodes) != 1200 {
		t.Fatalf("%v %+v", err, r)
	}
	if got := s.sizes; len(got) != 3 || got[0] != 500 || got[1] != 500 || got[2] != 200 {
		t.Fatalf("page sizes %v", got)
	}
	if got := strings.Join(s.afters, ","); got != ",c500,c1000" {
		t.Fatalf("cursors %q", got)
	}
	var last struct{ ID string }
	_ = json.Unmarshal(r.Nodes[1199], &last)
	if last.ID != "n1199" {
		t.Fatal(last.ID)
	}
}

func TestAllStopsAtTheCapSaysSoOnStderrAndSetsMore(t *testing.T) {
	s := &server{root: "projects", n: 5000}
	out, note, err := run(t, "projects", nil, s, Options{All: true, Cap: 700, Format: "json"})
	r := parse(t, out)
	if err != nil || r.Returned != 700 || !r.More || len(s.sizes) != 2 || s.sizes[0] != 500 || s.sizes[1] != 200 {
		t.Fatalf("%v %+v %v", err, r, s.sizes)
	}
	if note != "wiz-graph-client: NOTE: stopped at 700 records and more exist; narrow the filter\n" {
		t.Fatalf("%q", note)
	}
	// the real cap is 100,000
	if (Options{All: true}).limit() != 100000 {
		t.Fatal("default cap")
	}
}

func TestAllReadsEveryRecordWhenThereIsNoMoreAndNoNote(t *testing.T) {
	s := &server{root: "projects", n: 1100}
	out, note, err := run(t, "projects", nil, s, Options{All: true, Format: "json"})
	if r := parse(t, out); err != nil || note != "" || r.Returned != 1100 || r.More || len(s.sizes) != 3 {
		t.Fatalf("%v %q %+v", err, note, r)
	}
}

func TestACursorThatDoesNotAdvanceStopsThePaging(t *testing.T) {
	for _, cur := range []func(int) string{
		func(int) string { return "same" },                             // never changes
		func(int) string { return "" },                                 // missing
		func(e int) string { return "a" + strconv.Itoa(e%1000/500%2) }, // cycles between two values
	} {
		s := &server{root: "projects", n: 100000, cursor: cur}
		out, note, err := run(t, "projects", nil, s, Options{All: true, Format: "json"})
		r := parse(t, out)
		if err != nil || !r.More || len(s.sizes) > 4 || !strings.Contains(note, "does not advance") || !strings.Contains(note, "records and more may exist") {
			t.Fatalf("%v %q %+v %v", err, note, r, s.sizes)
		}
	}
}

func TestAFailureOnThePageOnePrintsNothingAndALaterFailureClosesTheDocument(t *testing.T) {
	boom := wizerr.New(wizerr.RetryExhausted, "boom")
	s := &server{root: "projects", n: 5000, fail: map[int]error{1: boom}}
	out, _, err := run(t, "projects", nil, s, Options{First: 1000, Format: "json"})
	if out != "" || !errors.Is(err, boom) {
		t.Fatalf("%q %v", out, err)
	}
	s = &server{root: "projects", n: 5000, fail: map[int]error{2: boom}}
	out, _, err = run(t, "projects", nil, s, Options{First: 1000, Format: "json"})
	r := parse(t, out)
	if !errors.Is(err, boom) || r.Returned != 500 || !r.More || r.Error != "RETRY_EXHAUSTED" || r.Total != 5000 {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestAnEmptyResultIsStillValid(t *testing.T) {
	s := &server{root: "projects", n: 0}
	out, note, err := run(t, "projects", nil, s, Options{First: 50, Format: "json"})
	if err != nil || note != "" || out != `{"total":0,"nodes":[],"returned":0,"more":false}`+"\n" {
		t.Fatalf("%v %q %q", err, note, out)
	}
	out, _, _ = run(t, "projects", nil, s, Options{First: 50, Format: "jsonl"})
	if out != "" {
		t.Fatal(out)
	}
	out, _, _ = run(t, "projects", nil, s, Options{First: 50, Format: "tsv"})
	if out != "id\tname\tslug\tbusinessUnit\tarchived\tcloudAccountCount\n" {
		t.Fatalf("%q", out)
	}
}

func TestAServerThatReturnsTooManyNodesIsTrimmed(t *testing.T) {
	s := &server{root: "projects", n: 100, extra: 5}
	out, _, _ := run(t, "projects", nil, s, Options{First: 10, Format: "json"})
	if r := parse(t, out); r.Returned != 10 || len(r.Nodes) != 10 || !r.More {
		t.Fatalf("%+v", r)
	}
}

func TestJSONLIsOneNodePerLineAndNotesTruncation(t *testing.T) {
	s := &server{root: "projects", n: 30, node: func(i int) string { return `{"id": "café ` + strconv.Itoa(i) + `",  "x":[1, 2]}` }}
	out, note, err := run(t, "projects", nil, s, Options{First: 12, Format: "jsonl"})
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if err != nil || len(lines) != 12 || lines[0] != "{\"id\":\"caf\\u00e9 0\",\"x\":[1,2]}" {
		t.Fatalf("%v %d %q", err, len(lines), lines[0])
	}
	if note != "wiz-graph-client: NOTE: returned 12 of 30; use --first or --all for more\n" {
		t.Fatalf("%q", note)
	}
	// no note when everything came back
	s = &server{root: "projects", n: 3}
	if _, note, _ = run(t, "projects", nil, s, Options{First: 12, Format: "jsonl"}); note != "" {
		t.Fatal(note)
	}
}

func TestOutputIsASCIIJSON(t *testing.T) {
	s := &server{root: "projects", n: 1, node: func(int) string { return "{\"id\":\"café \U0001F600 \"}" }}
	out, _, _ := run(t, "projects", nil, s, Options{First: 5, Format: "json"})
	for i := 0; i < len(out); i++ {
		if out[i] >= 0x7f {
			t.Fatalf("non-ASCII byte in %q", out)
		}
	}
	if !strings.Contains(out, "caf\\u00e9 \\ud83d\\ude00\\u2028") {
		t.Fatal(out)
	}
}

func TestTSVHasAHeaderEscapesControlsAndFollowsDottedPaths(t *testing.T) {
	s := &server{root: "issuesV2", n: 3, node: func(i int) string {
		return `{"id":"i` + strconv.Itoa(i) + `","severity":"HIGH","status":"OPEN","type":"T","createdAt":null,` +
			`"sourceRules":[{"name":"rule\tone"},{"name":"two\nlines"}],"entitySnapshot":{"name":"r\u001b[31m"}}`
	}}
	out, _, err := run(t, "issues", nil, s, Options{First: 5, Format: "tsv"})
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if err != nil || len(lines) != 4 {
		t.Fatalf("%v %q", err, out)
	}
	if lines[0] != "id\tseverity\tstatus\ttype\tcreatedAt\tsourceRules.name\tentitySnapshot.name" {
		t.Fatal(lines[0])
	}
	cells := strings.Split(lines[1], "\t")
	if len(cells) != 7 || cells[0] != "i0" || cells[4] != "" || cells[5] != `["rule\tone","two\nlines"]` || cells[6] != `r\x1b[31m` {
		t.Fatalf("%q", cells)
	}
	if strings.ContainsAny(out, "\x1b\r") {
		t.Fatal("a control character reached the output")
	}
}

func TestTSVRendersNumbersBooleansAndObjects(t *testing.T) {
	s := &server{root: "projects", n: 1, node: func(int) string {
		return `{"id":"a","name":12345678901234567890,"slug":true,"businessUnit":{"k":["v"]},"archived":false,"cloudAccountCount":1.50}`
	}}
	out, _, _ := run(t, "projects", nil, s, Options{First: 5, Format: "tsv"})
	if got := strings.Split(out, "\n")[1]; got != "a\t12345678901234567890\ttrue\t{\"k\":[\"v\"]}\tfalse\t1.50" {
		t.Fatalf("%q", got)
	}
}

func TestCountPrintsABareIntegerAndNotesAWizCap(t *testing.T) {
	pl, _ := Build("issues", nil, nil)
	var ob, nb bytes.Buffer
	var docs []string
	send := func(doc string, v json.RawMessage) (json.RawMessage, error) {
		docs = append(docs, doc+string(v))
		return json.RawMessage(`{"issuesV2":{"totalCount":76271}}`), nil
	}
	if err := pl.Count(send, &ob, &nb); err != nil || ob.String() != "76271\n" || nb.Len() != 0 || len(docs) != 1 || strings.Contains(docs[0], "nodes") {
		t.Fatalf("%v %q %q %v", err, ob.String(), nb.String(), docs)
	}
	g, _ := Build("graph-search", Params{"type": {"BUCKET"}}, nil)
	ob.Reset()
	capped := func(string, json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"graphSearch":{"totalCount":10000,"maxCountReached":true}}`), nil
	}
	if err := g.Count(capped, &ob, &nb); err != nil || ob.String() != "10000\n" || !strings.Contains(nb.String(), "capped at 10000") {
		t.Fatalf("%v %q %q", err, ob.String(), nb.String())
	}
	boom := wizerr.New(wizerr.GraphQLError, "x")
	if err := pl.Count(func(string, json.RawMessage) (json.RawMessage, error) { return nil, boom }, &ob, &nb); !errors.Is(err, boom) {
		t.Fatal(err)
	}
}

func TestGraphSearchUnwrapsEntitiesAndReportsAWizCap(t *testing.T) {
	s := &server{root: "graphSearch", n: 3, capped: true, node: func(i int) string {
		return `{"entities":[{"id":"e` + strconv.Itoa(i) + `","name":"n","type":"BUCKET"}]}`
	}}
	out, _, err := run(t, "graph-search", Params{"type": {"BUCKET"}}, s, Options{First: 5, Format: "json"})
	r := parse(t, out)
	if err != nil || !r.Capped || r.Total != 3 || len(r.Nodes) != 3 || string(r.Nodes[0]) != `{"id":"e0","name":"n","type":"BUCKET"}` {
		t.Fatalf("%v %+v %s", err, r, out)
	}
	if !strings.HasPrefix(out, `{"total":3,"capped":true,"nodes":[`) {
		t.Fatal(out)
	}
	// a result with no entity is dropped, not printed as null
	s = &server{root: "graphSearch", n: 2, node: func(i int) string {
		if i == 0 {
			return `{"entities":[]}`
		}
		return `{"entities":[{"id":"only"}]}`
	}}
	out, _, _ = run(t, "graph-search", Params{"type": {"BUCKET"}}, s, Options{First: 5, Format: "jsonl"})
	if out != `{"id":"only"}`+"\n" {
		t.Fatalf("%q", out)
	}
}

func TestAResponseWithoutTheRootObjectIsAnError(t *testing.T) {
	pl, _ := Build("projects", nil, nil)
	for _, body := range []string{`{}`, `{"other":{}}`, `[]`, `{"projects":"x"}`, `{"projects":{"nodes":{}}}`} {
		var ob, nb bytes.Buffer
		err := pl.Run(func(string, json.RawMessage) (json.RawMessage, error) { return json.RawMessage(body), nil }, Options{First: 5, Format: "json"}, &ob, &nb)
		if wizerr.CodeOf(err) != wizerr.HTTPError || ob.Len() != 0 {
			t.Errorf("%s: %v %q", body, err, ob.String())
		}
	}
	var ob, nb bytes.Buffer
	if err := pl.Run(nil, Options{First: 0, Format: "json"}, &ob, &nb); wizerr.CodeOf(err) != wizerr.Usage {
		t.Fatal(err)
	}
}
