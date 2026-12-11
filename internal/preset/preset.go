// SPDX-License-Identifier: Apache-2.0

// Package preset builds the read-only list queries behind the preset commands (issues, vulns, accounts and so on) and pages
// through their results.
//
// A preset has a fixed query shape.  The only text that reaches the document is the selection set, and it is assembled from the
// field catalog of the preset, never from user input.  Every filter value travels in the GraphQL variables.  Nothing here
// sends a request: the caller supplies a Sender, and the production Sender is the gated transport, so every page still passes
// the read-only gate.
package preset

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/gate"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// The defaults and limits in one place.  Changing one of them changes the behaviour of every preset.
const (
	DefaultFirst  = 50                 // records returned when --first is absent
	MaxPage       = 500                // largest page size sent to Wiz; the API refuses 1000 and above
	MaxAll        = 100_000            // --all stops here and says so
	MaxOutput     = 512 << 20          // bytes written by one run; the run stops there and says so
	MaxRunTime    = 30 * time.Minute   // wall-clock time of one run, checked between pages
	maxEmptyPages = 3                  // pages without a record, in a row, that end a run
	maxCursor     = 4096               // longest endCursor that is kept and sent back
	extraPages    = 50                 // pages beyond the minimum that a run may take before it stops
	nodeSlack     = 50                 // nodes accepted beyond the page size asked for
	DefaultStatus = "OPEN,IN_PROGRESS" // status filter of issues and vulns; --status any sends none
)

// Formats are the values of --format.
var Formats = []string{"json", "jsonl", "tsv"}

// Flag describes one flag of a preset.  Type is string, bool, int, csv or repeat, as in the command table.
type Flag struct {
	Name    string
	Type    string
	Meta    string
	Default string
	Enum    []string
	Desc    string
	// Required marks a flag the command cannot run without.
	Required bool
}

// CommonFlags are shared by every preset.
var CommonFlags = []Flag{
	{Name: "first", Type: "int", Default: strconv.Itoa(DefaultFirst), Desc: "records to return, 1 to " + strconv.Itoa(MaxAll) + "; pages of at most " + strconv.Itoa(MaxPage) + " are fetched until it is reached"},
	{Name: "all", Type: "bool", Desc: "return every record, stopping at " + strconv.Itoa(MaxAll) + "; excludes --first"},
	{Name: "fields", Type: "csv", Meta: "names", Desc: "fields to return; the defaults are marked * in help <command>"},
	{Name: "format", Type: "string", Meta: "fmt", Default: "json", Enum: Formats, Desc: "json is {total,nodes,returned,more}; jsonl is one record per line; tsv has a header row"},
	{Name: "count", Type: "bool", Desc: "print only the total as a bare integer"},
	{Name: "check", Type: "bool", Desc: "build and gate the query, print it as JSON and send nothing; needs no login"},
}

// Field is one selectable field.  Name is the dotted path of the value in the response, so it is also the key in the JSON output
// and the column in the TSV output.  Frag, when set, wraps the children of the first path segment in an inline fragment on that
// type, as a union such as VulnerableAsset needs.
type Field struct {
	Name    string
	Frag    string
	Default bool
	Desc    string
}

type varDecl struct{ name, typ string }

// Def is one preset.
type Def struct {
	Name    string
	Summary string
	Flags   []Flag
	Fields  []Field

	root    string                               // the Query field
	decls   []varDecl                            // variables besides first and after
	wrap    string                               // child of nodes that holds the record, "entities" for graph-search
	extra   string                               // an extra scalar selected on the connection
	filters func(a args) (map[string]any, error) // flag values to variable values
}

// Params holds the flag values of a command line: flag name to the values given.  A flag that is absent takes its default.
type Params map[string][]string

// Sender sends one gated document and returns the data value of the response.
type Sender func(doc string, vars json.RawMessage) (json.RawMessage, error)

// Options are the common flags.
type Options struct {
	First  int
	All    bool
	Format string
	Cap    int // the --all cap; 0 means MaxAll
	// MaxBytes and MaxTime override MaxOutput and MaxRunTime; they exist for tests.
	MaxBytes int64
	MaxTime  time.Duration
}

func (o Options) limit() int {
	if o.All {
		if o.Cap > 0 {
			return o.Cap
		}
		return MaxAll
	}
	return o.First
}

// All returns every preset, in help order.
func All() []*Def { return defs }

// Find returns the preset called name, or nil.
func Find(name string) *Def {
	for _, d := range defs {
		if d.Name == name {
			return d
		}
	}
	return nil
}

// Plan is a built preset: the documents and the variables that do not change from page to page.
type Plan struct {
	def      *Def
	cols     []Field
	doc      string
	countDoc string
	vars     map[string]any
}

// Build validates the flag values and the field names and builds the documents.  It sends nothing.
func Build(name string, p Params, fields []string) (*Plan, error) {
	d := Find(name)
	if d == nil {
		return nil, wizerr.New(wizerr.Usage, "unknown preset "+sanitize.String(name, 40))
	}
	cols, err := d.columns(fields)
	if err != nil {
		return nil, err
	}
	vals := Params{}
	for _, f := range d.Flags {
		if f.Default != "" {
			vals[f.Name] = []string{f.Default}
		}
	}
	for k, v := range p {
		vals[k] = v
	}
	vars, err := d.filters(args{cmd: d.Name, p: vals})
	if err != nil {
		return nil, err
	}
	return &Plan{def: d, cols: cols, doc: d.document(cols, false), countDoc: d.document(nil, true), vars: vars}, nil
}

// Columns are the names of the selected fields, in output order.
func (p *Plan) Columns() []string {
	out := make([]string, len(p.cols))
	for i, c := range p.cols {
		out[i] = c.Name
	}
	return out
}

// Request gates the document that would be sent first, with its variables, and returns both.  count selects the count document.
// It applies the checks of the send path, the variable limits included, so --check proves that the gate accepts the query without
// sending it.  A request the gate refuses comes back as the gate's error.
func (p *Plan) Request(o Options, count bool) (string, json.RawMessage, error) {
	doc, size := p.doc, min(o.limit(), MaxPage)
	if count {
		doc, size = p.countDoc, 1
	}
	vars, err := p.variables(size, "", count)
	if err != nil {
		return "", nil, err
	}
	if _, _, err := gate.BuildRequestBody(doc, vars, nil); err != nil {
		return "", nil, err
	}
	return doc, vars, nil
}

// variables is the variable object of one request.  The count document has no first variable and no cursor.
func (p *Plan) variables(size int, after string, count bool) (json.RawMessage, error) {
	m := make(map[string]any, len(p.vars)+2)
	for k, v := range p.vars {
		m[k] = v
	}
	if !count {
		m["first"] = size
		if after != "" {
			m["after"] = after
		}
	}
	b, err := sanitize.Marshal(m)
	if err != nil {
		return nil, wizerr.New(wizerr.Internal, p.def.Name+": the variables cannot be encoded")
	}
	return b, nil
}

// document builds the query text.  The selection comes from the catalog; the count document selects only the totals.
func (d *Def) document(cols []Field, count bool) string {
	var head, call string
	if !count {
		head, call = "$first:Int,$after:String", "first:$first,after:$after"
	} else {
		call = "first:1"
	}
	for _, v := range d.decls {
		head += "," + "$" + v.name + ":" + v.typ
		call += "," + v.name + ":$" + v.name
	}
	head = strings.TrimPrefix(head, ",")
	call = strings.TrimPrefix(call, ",")
	sel := "totalCount"
	if d.extra != "" {
		sel += " " + d.extra
	}
	if !count {
		body := selection(cols)
		if d.wrap != "" {
			body = d.wrap + "{" + body + "}"
		}
		sel += " pageInfo{hasNextPage endCursor} nodes{" + body + "}"
	}
	name := "Wgc" + strings.ToUpper(d.Name[:1]) + strings.ReplaceAll(d.Name[1:], "-", "")
	if count {
		name += "Count"
	}
	return "query " + name + "(" + head + "){" + d.root + "(" + call + "){" + sel + "}}"
}

// selNode is one node of the selection tree.
type selNode struct {
	name string
	frag string
	kids []*selNode
}

func (n *selNode) child(name string) *selNode {
	for _, k := range n.kids {
		if k.name == name {
			return k
		}
	}
	k := &selNode{name: name}
	n.kids = append(n.kids, k)
	return k
}

func (n *selNode) text() string {
	if len(n.kids) == 0 {
		return n.name
	}
	parts := make([]string, len(n.kids))
	for i, k := range n.kids {
		parts[i] = k.text()
	}
	inner := strings.Join(parts, " ")
	if n.frag != "" {
		inner = "... on " + n.frag + "{" + inner + "}"
	}
	return n.name + "{" + inner + "}"
}

// selection merges the dotted field names into one selection set: sourceRules.id and sourceRules.name become sourceRules{id name}.
func selection(cols []Field) string {
	root := &selNode{}
	for _, f := range cols {
		n := root
		for _, seg := range strings.Split(f.Name, ".") {
			n = n.child(seg)
		}
		if f.Frag != "" {
			root.child(strings.Split(f.Name, ".")[0]).frag = f.Frag
		}
	}
	parts := make([]string, len(root.kids))
	for i, k := range root.kids {
		parts[i] = k.text()
	}
	return strings.Join(parts, " ")
}

// columns resolves --fields against the catalog.  No names means the defaults.  Repeats are dropped.
func (d *Def) columns(names []string) ([]Field, error) {
	if len(names) == 0 {
		var out []Field
		for _, f := range d.Fields {
			if f.Default {
				out = append(out, f)
			}
		}
		return out, nil
	}
	var out []Field
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if seen[n] {
			continue
		}
		var hit *Field
		for i := range d.Fields {
			if d.Fields[i].Name == n {
				hit = &d.Fields[i]
			}
		}
		if hit == nil {
			return nil, wizerr.New(wizerr.Usage, d.Name+": --fields: unknown field "+sanitize.String(n, 40)+"; valid: "+d.fieldNames())
		}
		seen[n] = true
		out = append(out, *hit)
	}
	return out, nil
}

func (d *Def) fieldNames() string {
	names := make([]string, len(d.Fields))
	for i, f := range d.Fields {
		names[i] = f.Name
	}
	return strings.Join(names, " ")
}

// ---- flag values -------------------------------------------------------------------------------------------------------

// args reads the flag values of one preset and words every complaint the same way.
type args struct {
	cmd string
	p   Params
}

func (a args) bad(flag, msg string) error {
	return wizerr.New(wizerr.Usage, a.cmd+": --"+flag+": "+msg)
}

// one returns the single value of a flag, or "" when it was not given.
func (a args) one(flag string) (string, error) {
	v := a.p[flag]
	if len(v) == 0 {
		return "", nil
	}
	if len(v) > 1 || strings.TrimSpace(v[0]) == "" {
		return "", a.bad(flag, "needs one non-empty value")
	}
	return strings.TrimSpace(v[0]), nil
}

// list splits a csv flag.  It returns nil when the flag was not given.
func (a args) list(flag string) ([]string, error) {
	var out []string
	for _, v := range a.p[flag] {
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	if len(a.p[flag]) > 0 && len(out) == 0 {
		return nil, a.bad(flag, "needs at least one value")
	}
	return out, nil
}

// enum is list with every value matched, ignoring case, against valid; it returns the spelling Wiz expects.  The error lists
// the valid values.
func (a args) enum(flag string, valid []string) ([]string, error) {
	vals, err := a.list(flag)
	if err != nil || vals == nil {
		return nil, err
	}
	return a.matchAll(flag, vals, valid)
}

func (a args) matchAll(flag string, vals, valid []string) ([]string, error) {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		hit := ""
		for _, c := range valid {
			if strings.EqualFold(v, c) {
				hit = c
				break
			}
		}
		if hit == "" {
			return nil, a.bad(flag, "unknown value "+sanitize.String(v, 40)+"; valid: "+strings.Join(valid, " "))
		}
		out = append(out, hit)
	}
	return out, nil
}

// shaped is list with every value required to match re, for the identifier-like values whose full set is too large to embed.
// upper turns the values to upper case first, which is how Wiz spells its enum values.
func (a args) shaped(flag string, re *regexp.Regexp, what string, upper bool) ([]string, error) {
	vals, err := a.list(flag)
	if err != nil || vals == nil {
		return nil, err
	}
	for i, v := range vals {
		if upper {
			v = strings.ToUpper(v)
			vals[i] = v
		}
		if !re.MatchString(v) {
			return nil, a.bad(flag, "bad value "+sanitize.String(v, 40)+"; expected "+what)
		}
	}
	return vals, nil
}

// statuses is the status filter: the default, a list, or "any" for none.
func (a args) statuses(valid []string) ([]string, error) {
	vals, err := a.list("status")
	if err != nil || vals == nil {
		return nil, err
	}
	if len(vals) == 1 && strings.EqualFold(vals[0], "any") {
		return nil, nil
	}
	return a.matchAll("status", vals, valid)
}

// set copies non-empty values into the filter object and reports whether it holds anything.
func set(m map[string]any, key string, v any) {
	switch t := v.(type) {
	case []string:
		if len(t) == 0 {
			return
		}
	case string:
		if t == "" {
			return
		}
	case nil:
		return
	}
	m[key] = v
}
