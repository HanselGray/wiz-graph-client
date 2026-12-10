// SPDX-License-Identifier: Apache-2.0

package preset

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// page is one decoded connection.
type page struct {
	total   int
	capped  bool
	hasNext bool
	end     string
	nodes   []json.RawMessage
}

func (p *Plan) fetch(send Sender, size int, cursor string) (*page, error) {
	data, err := send(p.doc, p.variables(size, cursor, false))
	if err != nil {
		return nil, err
	}
	return p.decode(data)
}

// decode reads the connection under the preset's root field.  Nodes of a wrapped preset are unwrapped to their record.
func (p *Plan) decode(data json.RawMessage) (*page, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || root[p.def.root] == nil {
		return nil, wizerr.New(wizerr.HTTPError, "response has no "+p.def.root+" object").WithDetail("kind", "response")
	}
	var c struct {
		TotalCount      int  `json:"totalCount"`
		MaxCountReached bool `json:"maxCountReached"`
		PageInfo        struct {
			HasNextPage bool    `json:"hasNextPage"`
			EndCursor   *string `json:"endCursor"`
		} `json:"pageInfo"`
		Nodes []json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(root[p.def.root], &c); err != nil {
		return nil, wizerr.New(wizerr.HTTPError, "response "+p.def.root+" object has an unexpected shape").WithDetail("kind", "response")
	}
	pg := &page{total: c.TotalCount, capped: c.MaxCountReached, hasNext: c.PageInfo.HasNextPage}
	if c.PageInfo.EndCursor != nil {
		pg.end = *c.PageInfo.EndCursor
	}
	for _, n := range c.Nodes {
		if p.def.wrap == "" {
			pg.nodes = append(pg.nodes, n)
			continue
		}
		var w map[string][]json.RawMessage
		if json.Unmarshal(n, &w) == nil && len(w[p.def.wrap]) > 0 {
			pg.nodes = append(pg.nodes, w[p.def.wrap][0])
		}
	}
	return pg, nil
}

// Count sends the count document and prints the total as a bare integer.
func (p *Plan) Count(send Sender, out, note io.Writer) error {
	data, err := send(p.countDoc, p.variables(1, "", true))
	if err != nil {
		return err
	}
	pg, err := p.decode(data)
	if err != nil {
		return err
	}
	if pg.capped {
		noteLine(note, "the count is capped at "+strconv.Itoa(pg.total)+" by Wiz; the real total is higher")
	}
	_, _ = io.WriteString(out, strconv.Itoa(pg.total)+"\n")
	return nil
}

func noteLine(w io.Writer, msg string) {
	_, _ = io.WriteString(w, "wiz-graph-client: NOTE: "+msg+"\n")
}

// Run fetches pages until o.First records, or every record up to the cap with o.All, and writes each page as it arrives.  It stops
// early when Wiz reports no further page or hands back a cursor it has already given.  A failure on the first page prints nothing;
// a failure later closes a json document with "more":true and an "error" code, and returns the error.
func (p *Plan) Run(send Sender, o Options, out, note io.Writer) error {
	limit := o.limit()
	if limit < 1 {
		return wizerr.New(wizerr.Usage, p.def.Name+": the record limit must be at least 1")
	}
	w := &sink{plan: p, format: o.Format, out: out}
	seen := map[string]bool{}
	cursor, returned, more, why := "", 0, false, ""
	for {
		pg, err := p.fetch(send, min(limit-returned, MaxPage), cursor)
		if err != nil {
			if w.started {
				w.finish(returned, true, string(wizerr.CodeOf(err)))
			}
			return err
		}
		if !w.started {
			w.begin(pg)
		}
		take := min(len(pg.nodes), limit-returned)
		w.rows(pg.nodes[:take])
		returned += take
		if take < len(pg.nodes) || (returned >= limit && pg.hasNext) {
			more = true
		}
		if returned >= limit || !pg.hasNext {
			break
		}
		if pg.end == "" || seen[pg.end] {
			more, why = true, "Wiz sent a cursor that does not advance"
			break
		}
		seen[pg.end] = true
		cursor = pg.end
	}
	w.finish(returned, more, "")
	switch {
	case why != "":
		noteLine(note, why+"; stopped after "+strconv.Itoa(returned)+" records and more may exist")
	case more && o.All:
		noteLine(note, "stopped at "+strconv.Itoa(returned)+" records and more exist; narrow the filter")
	case more && w.format != "json":
		noteLine(note, "returned "+strconv.Itoa(returned)+" of "+strconv.Itoa(w.total)+"; use --first or --all for more")
	}
	return nil
}

// sink writes the three output formats.
type sink struct {
	plan    *Plan
	format  string
	out     io.Writer
	started bool
	wrote   bool
	total   int
}

func (s *sink) begin(pg *page) {
	s.started, s.total = true, pg.total
	var b bytes.Buffer
	switch s.format {
	case "tsv":
		b.WriteString(strings.Join(s.plan.Columns(), "\t") + "\n")
	case "jsonl":
	default:
		b.WriteString(`{"total":` + strconv.Itoa(pg.total))
		if pg.capped {
			b.WriteString(`,"capped":true`)
		}
		b.WriteString(`,"nodes":[`)
	}
	_, _ = s.out.Write(b.Bytes())
}

// rows writes one page.
func (s *sink) rows(nodes []json.RawMessage) {
	var b bytes.Buffer
	for _, n := range nodes {
		switch s.format {
		case "tsv":
			b.WriteString(s.tsvRow(n) + "\n")
		case "jsonl":
			b.Write(compact(n))
			b.WriteByte('\n')
		default:
			if s.wrote {
				b.WriteByte(',')
			}
			b.Write(compact(n))
		}
		s.wrote = true
	}
	_, _ = s.out.Write(b.Bytes())
}

// finish closes a json document.  The other formats have no trailer.
func (s *sink) finish(returned int, more bool, errCode string) {
	if s.format != "json" || !s.started {
		return
	}
	t := `],"returned":` + strconv.Itoa(returned) + `,"more":` + strconv.FormatBool(more)
	if errCode != "" {
		t += `,"error":"` + errCode + `"`
	}
	_, _ = io.WriteString(s.out, t+"}\n")
}

// compact is the node as one line of ASCII JSON.
func compact(n json.RawMessage) []byte {
	var b bytes.Buffer
	if json.Compact(&b, n) != nil {
		return []byte("null")
	}
	return sanitize.ASCIIJSON(b.Bytes())
}

func (s *sink) tsvRow(n json.RawMessage) string {
	dec := json.NewDecoder(bytes.NewReader(n))
	dec.UseNumber()
	var v any
	_ = dec.Decode(&v)
	cols := s.plan.cols
	cells := make([]string, len(cols))
	for i, c := range cols {
		cells[i] = render(walk(v, strings.Split(c.Name, ".")))
	}
	return strings.Join(cells, "\t")
}

// walk follows a dotted path.  A list on the way is walked element by element, so projects.name is the list of names.
func walk(v any, path []string) any {
	for i, k := range path {
		switch t := v.(type) {
		case map[string]any:
			v = t[k]
		case []any:
			out := make([]any, len(t))
			for j, e := range t {
				out[j] = walk(e, path[i:])
			}
			return out
		default:
			return nil
		}
	}
	return v
}

// cellLimit caps one TSV cell by code points; it is far above any Wiz value and only keeps the sanitizer's loop bounded.
const cellLimit = 1 << 20

// render turns a value into one TSV cell: text with every control character escaped, numbers and booleans as written, and
// objects and lists as ASCII JSON.
func render(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return sanitize.String(t, cellLimit)
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	b, err := sanitize.Marshal(v)
	if err != nil {
		return ""
	}
	return sanitize.String(string(b), cellLimit)
}
