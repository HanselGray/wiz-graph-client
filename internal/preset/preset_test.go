// SPDX-License-Identifier: Apache-2.0

package preset

import (
	"encoding/json"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/gate"
)

func allNames(d *Def) []string {
	var out []string
	for _, f := range d.Fields {
		out = append(out, f.Name)
	}
	return out
}

// base is the one flag a preset cannot run without.
func base(name string) Params {
	if name == "graph-search" {
		return Params{"type": {"BUCKET"}}
	}
	return nil
}

func vars(t *testing.T, name string, p Params) string {
	t.Helper()
	pl, err := Build(name, p, nil)
	if err != nil {
		t.Fatalf("%s %v: %v", name, p, err)
	}
	_, v, err := pl.Request(Options{First: 50}, false)
	if err != nil {
		t.Fatal(err)
	}
	return string(v)
}

func TestTheDocumentedDefaultsAreTheOnesInTheCode(t *testing.T) {
	if DefaultFirst != 50 || MaxPage != 500 || MaxAll != 100000 || DefaultStatus != "OPEN,IN_PROGRESS" {
		t.Fatalf("%d %d %d %s", DefaultFirst, MaxPage, MaxAll, DefaultStatus)
	}
	if len(All()) != 7 {
		t.Fatalf("expected 7 presets, got %d", len(All()))
	}
}

// Every preset document, with every field selected, passes the read-only gate, and so does its count document.
func TestEveryPresetDocumentPassesTheGate(t *testing.T) {
	for _, d := range All() {
		pl, err := Build(d.Name, base(d.Name), allNames(d))
		if err != nil {
			t.Fatalf("%s: %v", d.Name, err)
		}
		for _, count := range []bool{false, true} {
			doc, _, err := pl.Request(Options{First: 50}, count)
			if err != nil {
				t.Errorf("%s count=%v: %v", d.Name, count, err)
			}
			if _, err := gate.Check(doc, nil); err != nil || !strings.HasPrefix(doc, "query Wgc") {
				t.Errorf("%s: %v %q", d.Name, err, doc)
			}
		}
	}
}

// A filter value never reaches the document text: the document is the same whatever the values are.
func TestFilterValuesTravelInVariablesNeverInTheDocument(t *testing.T) {
	evil := `x"){ mutation { y } } #`
	cases := []struct {
		name string
		p    Params
	}{
		{"issues", Params{"project": {evil}, "rule": {evil}}},
		{"vulns", Params{"cve": {evil}, "asset": {evil}, "asset-contains": {evil}, "project": {evil}}},
		{"accounts", Params{"search": {evil}, "project": {evil}}},
		{"projects", Params{"search": {evil}}},
		{"clusters", Params{"search": {evil}}},
		{"resource", Params{"search": {evil}, "name": {evil}}},
		{"graph-search", Params{"type": {"BUCKET"}, "where": {"name:CONTAINS:" + evil}}},
	}
	for _, c := range cases {
		plain := Params{}
		if c.name == "graph-search" {
			plain["type"] = []string{"BUCKET"}
		}
		a, err := Build(c.name, c.p, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		b, _ := Build(c.name, plain, nil)
		da, va, _ := a.Request(Options{First: 50}, false)
		db, _, _ := b.Request(Options{First: 50}, false)
		if da != db || strings.Contains(da, "mutation") || !strings.Contains(string(va), "mutation") {
			t.Errorf("%s: the document changed with the filter value, or the value is not in the variables", c.name)
		}
	}
}

func TestVariablesOfEveryPreset(t *testing.T) {
	uuid := "1b4e2f5c-0a77-4c2e-9d61-3f0e8a2b7c10"
	cases := []struct {
		name string
		p    Params
		want string
	}{
		{"issues", nil, `{"filterBy":{"status":["OPEN","IN_PROGRESS"]},"first":50,"orderBy":{"direction":"DESC","field":"SEVERITY"}}`},
		{"issues", Params{"status": {"any"}}, `{"first":50,"orderBy":{"direction":"DESC","field":"SEVERITY"}}`},
		{"issues", Params{"status": {"ANY"}, "severity": {"critical,high"}, "type": {"toxic_combination"}, "project": {"p1, p2"}, "rule": {"r1"}},
			`{"filterBy":{"project":["p1","p2"],"severity":["CRITICAL","HIGH"],"sourceRule":{"id":["r1"]},"type":["TOXIC_COMBINATION"]},"first":50,"orderBy":{"direction":"DESC","field":"SEVERITY"}}`},
		{"vulns", nil, `{"filterBy":{"status":["OPEN","IN_PROGRESS"]},"first":50}`},
		{"vulns", Params{"cve": {"cve-2021-44228,GHSA-xxxx"}, "has-fix": {"false"}, "severity": {"none"}, "status": {"resolved"}, "project": {"p"}, "asset": {"a1,a2"}, "asset-contains": {"web"}},
			`{"filterBy":{"assetName":{"contains":["web"],"equals":["a1","a2"]},"hasFix":false,"projectIdV2":{"equals":["p"]},"severity":["NONE"],"status":["RESOLVED"],"vulnerabilityExternalIdV2":{"equals":["CVE-2021-44228","GHSA-xxxx"]}},"first":50}`},
		{"accounts", nil, `{"first":50}`},
		{"accounts", Params{"cloud": {"azure,aws"}, "search": {"prod"}, "project": {"p"}}, `{"filterBy":{"cloudProvider":["Azure","AWS"],"projectId":"p","search":["prod"]},"first":50}`},
		{"projects", nil, `{"first":50}`},
		{"projects", Params{"search": {"x"}}, `{"filterBy":{"search":"x"},"first":50}`},
		{"clusters", nil, `{"filterBy":{"type":{"equals":["KUBERNETES_CLUSTER"]}},"first":50}`},
		{"clusters", Params{"cloud": {"gcp"}, "search": {"s"}}, `{"filterBy":{"cloudPlatform":{"equals":["GCP"]},"search":"s","type":{"equals":["KUBERNETES_CLUSTER"]}},"first":50}`},
		{"resource", Params{"id": {uuid}, "type": {"bucket,virtual_machine"}, "cloud": {"aws"}, "name": {"eks"}, "search": {"q"}},
			`{"filterBy":{"cloudPlatform":{"equals":["AWS"]},"id":{"equals":["` + uuid + `"]},"name":{"contains":["eks"]},"search":"q","type":{"equals":["BUCKET","VIRTUAL_MACHINE"]}},"first":50}`},
		{"graph-search", Params{"type": {"virtual_machine"}}, `{"first":50,"query":{"select":true,"type":["VIRTUAL_MACHINE"]}}`},
		{"graph-search", Params{"type": {"BUCKET"}, "where": {"isPublic:EQUALS:true", "size:NOT_EQUALS:12", "name:starts_with:a:b", "name:CONTAINS:\"true\"", "x:EQUALS:07x"}},
			`{"first":50,"query":{"select":true,"type":["BUCKET"],"where":{"isPublic":{"EQUALS":true},"name":{"CONTAINS":"true","STARTS_WITH":"a:b"},"size":{"NOT_EQUALS":12},"x":{"EQUALS":"07x"}}}}`},
	}
	for _, c := range cases {
		if got := vars(t, c.name, c.p); got != c.want {
			t.Errorf("%s %v\n got  %s\n want %s", c.name, c.p, got, c.want)
		}
	}
}

func TestBadValuesFailWithOneLineThatListsTheValidOnes(t *testing.T) {
	uuid := "1b4e2f5c-0a77-4c2e-9d61-3f0e8a2b7c10"
	cases := []struct {
		name string
		p    Params
		want string
	}{
		{"issues", Params{"severity": {"urgent"}}, "--severity: unknown value urgent; valid: INFORMATIONAL LOW MEDIUM HIGH CRITICAL"},
		{"issues", Params{"status": {"open,done"}}, "--status: unknown value done; valid: OPEN IN_PROGRESS RESOLVED REJECTED"},
		{"issues", Params{"type": {"x"}}, "--type: unknown value x; valid: TOXIC_COMBINATION"},
		{"issues", Params{"project": {","}}, "--project: needs at least one value"},
		{"vulns", Params{"severity": {"informational"}}, "valid: NONE LOW MEDIUM HIGH CRITICAL"},
		{"vulns", Params{"has-fix": {"maybe"}}, "--has-fix: unknown value maybe; valid: true false"},
		{"vulns", Params{"has-fix": {"true,false"}}, "--has-fix: needs one value"},
		{"vulns", Params{"asset-contains": {"a"}}, "--asset-contains: needs 2 characters or more"},
		{"vulns", Params{"asset-contains": {"a", "b"}}, "--asset-contains: needs one non-empty value"},
		{"accounts", Params{"cloud": {"mars"}}, "--cloud: unknown value mars; valid: AWS Azure GCP"},
		{"clusters", Params{"cloud": {"eks"}}, "--cloud: unknown value eks; valid: AWS Azure GCP"},
		{"resource", Params{"id": {"abc"}}, "--id: bad value abc; expected a UUID"},
		{"resource", Params{"type": {"vm;drop"}}, "--type: bad value VM;DROP; expected an entity type"},
		{"graph-search", nil, "--type: takes exactly one entity type"},
		{"graph-search", Params{"type": {"A1,B1"}}, "--type: takes exactly one entity type"},
		{"graph-search", Params{"type": {"BUCKET"}, "where": {"nocolon"}}, "--where: expected prop:OP:value, got nocolon"},
		{"graph-search", Params{"type": {"BUCKET"}, "where": {"a b:EQUALS:1"}}, "--where: bad property name a b"},
		{"graph-search", Params{"type": {"BUCKET"}, "where": {"a:LIKE:1"}}, "--where: unknown value LIKE; valid: CONTAINS EQUALS NOT_EQUALS STARTS_WITH"},
		{"graph-search", Params{"type": {"BUCKET"}, "where": {"a:EQUALS:1", "a:equals:2"}}, "--where: property a has two EQUALS filters"},
	}
	for _, c := range cases {
		_, err := Build(c.name, c.p, nil)
		e := wizerr.Of(err)
		if e == nil || e.Code != wizerr.Usage || !strings.Contains(e.Message, c.name+": "+c.want) && !strings.Contains(e.Message, c.want) {
			t.Errorf("%s %v: %v", c.name, c.p, err)
			continue
		}
		if strings.Contains(e.Message, "\n") || len(e.Message) > 400 {
			t.Errorf("%s: message is not short and on one line: %q", c.name, e.Message)
		}
	}
	if _, err := Build("resource", Params{"id": {uuid}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Build("nope", nil, nil); wizerr.CodeOf(err) != wizerr.Usage {
		t.Fatal(err)
	}
}

func TestFieldsAreCheckedAgainstTheCatalogAndMergedIntoOneSelection(t *testing.T) {
	_, err := Build("issues", nil, []string{"id", "nope"})
	if e := wizerr.Of(err); e == nil || e.Code != wizerr.Usage || !strings.Contains(e.Message, "--fields: unknown field nope; valid: id severity status") || len(e.Message) > 600 {
		t.Fatalf("%v", err)
	}
	pl, err := Build("issues", nil, []string{"sourceRules.id", "id", "sourceRules.name", "id", " entitySnapshot.name"})
	if err != nil {
		t.Fatal(err)
	}
	doc, _, _ := pl.Request(Options{First: 1}, false)
	if !strings.Contains(doc, "nodes{sourceRules{id name} id entitySnapshot{name}}") || strings.Count(doc, "id") < 2 {
		t.Fatal(doc)
	}
	if got := strings.Join(pl.Columns(), ","); got != "sourceRules.id,id,sourceRules.name,entitySnapshot.name" {
		t.Fatal(got)
	}
	pl, _ = Build("vulns", nil, []string{"name", "vulnerableAsset.name", "vulnerableAsset.type"})
	if doc, _, _ := pl.Request(Options{First: 1}, false); !strings.Contains(doc, "nodes{name vulnerableAsset{... on VulnerableAssetBase{name type}}}") {
		t.Fatal(doc)
	}
	pl, _ = Build("graph-search", Params{"type": {"BUCKET"}}, nil)
	if doc, _, _ := pl.Request(Options{First: 1}, false); !strings.Contains(doc, "graphSearch(first:$first,after:$after,query:$query){totalCount maxCountReached pageInfo{hasNextPage endCursor} nodes{entities{id name type}}}") {
		t.Fatal(doc)
	}
}

func TestDefaultFieldsAreSmallAndTheCatalogsAreSound(t *testing.T) {
	for _, d := range All() {
		seen := map[string]bool{}
		defaults := 0
		for _, f := range d.Fields {
			if seen[f.Name] || f.Name == "" || strings.HasPrefix(f.Name, ".") || strings.HasSuffix(f.Name, ".") || strings.Contains(f.Name, "..") {
				t.Errorf("%s: bad or repeated field %q", d.Name, f.Name)
			}
			seen[f.Name] = true
			if f.Default {
				defaults++
			}
		}
		if defaults < 3 || defaults > 10 {
			t.Errorf("%s: %d default fields", d.Name, defaults)
		}
		pl, _ := Build(d.Name, base(d.Name), nil)
		if len(pl.Columns()) != defaults {
			t.Errorf("%s: columns %d, defaults %d", d.Name, len(pl.Columns()), defaults)
		}
	}
	cl, _ := Build("clusters", nil, nil)
	for _, c := range cl.Columns() {
		if c == "type" {
			t.Error("clusters should not default to type")
		}
	}
}

func TestTheCountDocumentSelectsOnlyTotals(t *testing.T) {
	pl, _ := Build("issues", Params{"severity": {"low"}}, nil)
	doc, v, err := pl.Request(Options{First: 50}, true)
	if err != nil || strings.Contains(doc, "nodes") || strings.Contains(doc, "$first") || !strings.Contains(doc, "first:1") {
		t.Fatal(doc, err)
	}
	var m map[string]any
	if json.Unmarshal(v, &m) != nil || m["first"] != nil || m["after"] != nil || m["filterBy"] == nil {
		t.Fatal(string(v))
	}
}

func TestRequestPageSizeIsCappedAt500(t *testing.T) {
	pl, _ := Build("projects", nil, nil)
	for _, c := range []struct {
		o    Options
		want string
	}{
		{Options{First: 7}, `"first":7`}, {Options{First: 800}, `"first":500`}, {Options{All: true}, `"first":500`}, {Options{All: true, Cap: 20}, `"first":20`},
	} {
		if _, v, _ := pl.Request(c.o, false); !strings.Contains(string(v), c.want) {
			t.Errorf("%+v: %s", c.o, v)
		}
	}
}
