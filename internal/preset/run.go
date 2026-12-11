// SPDX-License-Identifier: Apache-2.0

package preset

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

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
	vars, err := p.variables(size, cursor, false)
	if err != nil {
		return nil, err
	}
	data, err := send(p.doc, vars)
	if err != nil {
		return nil, err
	}
	return p.decode(data, size)
}

var errShape = errors.New("shape")

// object walks the members of the JSON object that starts at the decoder's next token and calls member for each key; member must
// consume the value.  A null value is an empty object.
func object(dec *json.Decoder, member func(key string) error) error {
	t, err := dec.Token()
	if err != nil {
		return errShape
	}
	if t == nil {
		return nil
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errShape
	}
	return members(dec, member)
}

// members is object after the opening brace.
func members(dec *json.Decoder, member func(key string) error) error {
	for dec.More() {
		kt, err := dec.Token()
		key, ok := kt.(string)
		if err != nil || !ok {
			return errShape
		}
		if err := member(key); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return errShape
	}
	return nil
}

// skip consumes one value of any type without keeping it.
func skip(dec *json.Decoder) error {
	for depth := 0; ; {
		t, err := dec.Token()
		if err != nil {
			return errShape
		}
		if d, ok := t.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// decode reads the connection under the preset's root field, token by token: the nodes are taken one at a time and the read stops
// as soon as there are more of them than the page asked for, so a page of millions of tiny nodes cannot make the program hold
// them.  Nodes of a wrapped preset are unwrapped to their record.
func (p *Plan) decode(data json.RawMessage, size int) (*page, error) {
	noRoot := wizerr.New(wizerr.HTTPError, "response has no "+p.def.root+" object").WithDetail("kind", "response")
	shape := wizerr.New(wizerr.HTTPError, "response "+p.def.root+" object has an unexpected shape").WithDetail("kind", "response")
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, noRoot
	}
	pg := &page{}
	found := false
	err := members(dec, func(key string) error {
		if key != p.def.root {
			return skip(dec)
		}
		found = true
		return object(dec, func(k string) error {
			switch k {
			case "totalCount":
				return dec.Decode(&pg.total)
			case "maxCountReached":
				return dec.Decode(&pg.capped)
			case "pageInfo":
				var info struct {
					HasNextPage bool    `json:"hasNextPage"`
					EndCursor   *string `json:"endCursor"`
				}
				if err := dec.Decode(&info); err != nil {
					return err
				}
				pg.hasNext = info.HasNextPage
				if info.EndCursor != nil {
					pg.end = *info.EndCursor
				}
				return nil
			case "nodes":
				return p.nodes(dec, pg, size+nodeSlack)
			}
			return skip(dec)
		})
	})
	var limit *wizerr.Error
	switch {
	case errors.As(err, &limit):
		return nil, limit
	case err != nil:
		return nil, shape
	case !found:
		return nil, noRoot
	}
	return pg, nil
}

// nodes reads the nodes array into pg, refusing more than max of them.
func (p *Plan) nodes(dec *json.Decoder, pg *page, max int) error {
	t, err := dec.Token()
	if err != nil {
		return errShape
	}
	if t == nil {
		return nil
	}
	if d, ok := t.(json.Delim); !ok || d != '[' {
		return errShape
	}
	for n := 0; dec.More(); n++ {
		if n >= max {
			return wizerr.New(wizerr.LimitExceeded, p.def.Name+": the page holds more than "+strconv.Itoa(max)+" nodes; refusing to read it").
				WithDetail("kind", "response")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return errShape
		}
		if p.def.wrap == "" {
			pg.nodes = append(pg.nodes, raw)
			continue
		}
		var w map[string][]json.RawMessage
		if json.Unmarshal(raw, &w) == nil && len(w[p.def.wrap]) > 0 {
			pg.nodes = append(pg.nodes, w[p.def.wrap][0])
		}
	}
	if _, err := dec.Token(); err != nil {
		return errShape
	}
	return nil
}

// Count sends the count document and prints the total as a bare integer.
func (p *Plan) Count(send Sender, out, note io.Writer) error {
	vars, err := p.variables(1, "", true)
	if err != nil {
		return err
	}
	data, err := send(p.countDoc, vars)
	if err != nil {
		return err
	}
	pg, err := p.decode(data, 1)
	if err != nil {
		return err
	}
	if pg.capped {
		noteLine(note, "the count is capped at "+strconv.Itoa(pg.total)+" by Wiz; the real total is higher")
	}
	if _, err := io.WriteString(out, strconv.Itoa(pg.total)+"\n"); err != nil {
		return writeFailed()
	}
	return nil
}

// writeFailed is the error of an output that cannot be written (a full disk, a closed target): the run stops and the exit status says so,
// instead of fetching every page into the void and reporting success.
func writeFailed() error {
	return wizerr.New(wizerr.LocalFSRefused, "cannot write the output; is the disk full or the target closed?")
}

func noteLine(w io.Writer, msg string) {
	_, _ = io.WriteString(w, "wiz-graph-client: NOTE: "+msg+"\n")
}

// now is the clock of the run-time limit; tests replace it.
var now = time.Now

// Run fetches pages until o.First records, or every record up to the cap with o.All, and writes each page as it arrives.  It stops
// early, with a note and a zero exit status, when Wiz reports no further page, hands back a cursor it has already given or one that
// is too long, sends several pages in a row without a record, needs more pages than a well-behaved server would, or when the bytes
// written or the run time reach their limit.  A failure on the first page prints nothing; a failure later closes a json document
// with "more":true and an "error" code, and returns the error.
func (p *Plan) Run(send Sender, o Options, out, note io.Writer) error {
	limit := o.limit()
	if limit < 1 {
		return wizerr.New(wizerr.Usage, p.def.Name+": the record limit must be at least 1")
	}
	maxBytes, maxTime := o.MaxBytes, o.MaxTime
	if maxBytes <= 0 {
		maxBytes = MaxOutput
	}
	if maxTime <= 0 {
		maxTime = MaxRunTime
	}
	maxPages := (limit+MaxPage-1)/MaxPage + extraPages
	w := &sink{plan: p, format: o.Format, out: out, max: maxBytes}
	seen := map[string]bool{}
	cursor, returned, more, why := "", 0, false, ""
	pages, empty, start := 0, 0, now()
	for {
		if pages >= maxPages {
			more, why = true, "Wiz needed more than "+strconv.Itoa(maxPages)+" pages"
			break
		}
		if now().Sub(start) > maxTime {
			more, why = true, "the run reached its time limit of "+maxTime.String()
			break
		}
		pg, err := p.fetch(send, min(limit-returned, MaxPage), cursor)
		if err != nil {
			if w.started {
				w.finish(returned, true, string(wizerr.CodeOf(err)))
			}
			return err
		}
		pages++
		if !w.started {
			w.begin(pg)
		}
		take := min(len(pg.nodes), limit-returned)
		wrote := w.rows(pg.nodes[:take])
		returned += wrote
		if w.failed {
			return writeFailed()
		}
		if wrote < take {
			more, why = true, "the output reached its limit of "+strconv.FormatInt(maxBytes>>20, 10)+" MiB"
			break
		}
		if take < len(pg.nodes) || (returned >= limit && pg.hasNext) {
			more = true
		}
		if returned >= limit || !pg.hasNext {
			break
		}
		if take == 0 {
			empty++
		} else {
			empty = 0
		}
		if empty >= maxEmptyPages {
			more, why = true, "Wiz sent "+strconv.Itoa(empty)+" pages in a row without a record"
			break
		}
		if pg.end == "" || seen[pg.end] || len(pg.end) > maxCursor {
			more, why = true, "Wiz sent a cursor that does not advance"
			break
		}
		seen[pg.end] = true
		cursor = pg.end
	}
	w.finish(returned, more, "")
	if w.failed {
		return writeFailed()
	}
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
	size    int64        // bytes handed to out so far
	max     int64        // the output limit
	failed  bool         // a write failed; nothing more is written
	paths   [][]string   // the dotted column names split once, for tsv
	buf     bytes.Buffer // the rows of the page being written; kept between pages so its capacity is reused
	tmp     bytes.Buffer // one node, compacted
}

// put writes b and counts it.  After the first failed write it writes nothing more.
func (s *sink) put(b []byte) {
	if s.failed {
		return
	}
	n, err := s.out.Write(b)
	s.size += int64(n)
	s.failed = err != nil
}

func (s *sink) begin(pg *page) {
	s.started, s.total = true, pg.total
	var b bytes.Buffer
	switch s.format {
	case "tsv":
		b.WriteString(strings.Join(s.plan.Columns(), "\t") + "\n")
		s.paths = make([][]string, len(s.plan.cols))
		for i, c := range s.plan.cols {
			s.paths[i] = strings.Split(c.Name, ".")
		}
	case "jsonl":
	default:
		b.WriteString(`{"total":` + strconv.Itoa(pg.total))
		if pg.capped {
			b.WriteString(`,"capped":true`)
		}
		b.WriteString(`,"nodes":[`)
	}
	s.put(b.Bytes())
}

// flushAt is the size at which rows hands its buffer to the writer, so one page is never held twice in escaped form.
const flushAt = 1 << 20

// rows writes the nodes of one page and returns how many it wrote.  It stops before a node once the output limit is reached.
func (s *sink) rows(nodes []json.RawMessage) int {
	b := &s.buf
	b.Reset()
	for i, n := range nodes {
		if s.failed || s.size+int64(b.Len()) >= s.max {
			s.put(b.Bytes())
			return i
		}
		switch s.format {
		case "tsv":
			s.tsvRow(b, n)
			b.WriteByte('\n')
		case "jsonl":
			s.compact(b, n)
			b.WriteByte('\n')
		default:
			if s.wrote {
				b.WriteByte(',')
			}
			s.compact(b, n)
		}
		s.wrote = true
		if b.Len() >= flushAt {
			s.put(b.Bytes())
			b.Reset()
		}
	}
	s.put(b.Bytes())
	return len(nodes)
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
	s.put([]byte(t + "}\n"))
}

// compact appends the node to b as one line of ASCII JSON.
func (s *sink) compact(b *bytes.Buffer, n json.RawMessage) {
	s.tmp.Reset()
	if json.Compact(&s.tmp, n) != nil {
		b.WriteString("null")
		return
	}
	b.Write(sanitize.ASCIIJSON(s.tmp.Bytes()))
}

// tsvRow appends the cells of one node to b, separated by tabs.
func (s *sink) tsvRow(b *bytes.Buffer, n json.RawMessage) {
	dec := json.NewDecoder(bytes.NewReader(n))
	dec.UseNumber()
	var v any
	_ = dec.Decode(&v)
	for i, path := range s.paths {
		if i > 0 {
			b.WriteByte('\t')
		}
		b.WriteString(render(walk(v, path)))
	}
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

// render turns a value into one TSV cell: text with every control character escaped (sanitize.Cell, which also guards the
// first character and the backslash), numbers and booleans as written, and objects and lists as ASCII JSON.
func render(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return sanitize.Cell(t, cellLimit)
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
