// SPDX-License-Identifier: Apache-2.0

// Package yamlspec reads the query file given to `query -f`.  The file is GraphQL text, or a spec in YAML or JSON that carries the
// query: a mapping with the keys query (a string, or a list of strings joined with line feeds), variables (a mapping) and
// operation (a name).  KYAML, the always-flow, double-quoted style, is the recommended way to write one.  A file that is valid
// JSON is read by internal/strictjson, not by the YAML reader, so its strings and numbers stay exactly as written.  Other YAML is
// accepted when it stays inside the rules below; a file that starts with a directive (%YAML, %TAG), a tag or an anchor is not
// detected as a spec and goes to the gate as GraphQL text.
//
// The YAML is decoded by go.yaml.in/yaml/v3 into a yaml.Node tree, never into Go values, and this package walks the tree itself
// and writes the JSON.  It refuses what could surprise or hurt: a second document, anchors, aliases and merge keys (so no
// expansion bomb can start), tags outside the core schema and the non-specific tag !, keys that are not strings, duplicate keys,
// NaN and infinity, nesting deeper than MaxDepth and a file larger than MaxBytes.  Plain scalars are typed here with the YAML 1.2
// core-schema patterns, not by the library: integers are decimal, 0o octal or 0x hex and must fit int64, and a plain scalar that
// looks like a number but is not one in the core schema (0123, 1_000, 0b101, 0X1F, -0x1f, 1e999) is refused with a hint to quote
// it, so that no reader can give it another value.  no, yes, on and off stay strings.  The JSON then goes through
// internal/strictjson into the three known keys; anything else is an error.
//
// Every error names the line and column when the YAML gives them.  An error never carries text from the file (no value, tag,
// anchor or key); its path is the top-level field, such as variables, and the position says the rest.  Load and Parse both refuse a
// file over MaxBytes; the callers bound their reads as well.
package yamlspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/strictjson"
)

// The limits.
const (
	MaxBytes = config.MaxDocBytes // the file, checked before any YAML is read
	MaxDepth = 20                 // collections open at once
	maxJSON  = 2 << 20            // the JSON built from the tree
)

// Query is a loaded query file.
type Query struct {
	Doc       string          // the GraphQL text
	Variables json.RawMessage // a compact JSON object, or nil
	Operation string          // from the file's operation key; "" when absent
	Form      string          // graphql, yaml or json
}

// Error is a refusal.  Line and Col are 1-based and 0 when the YAML gave none; Path is the top-level field the value is in, or "".
// Limit marks a size refusal, which has no position.  No field holds text from the file.
type Error struct {
	Line, Col int
	Path, Msg string
	Limit     bool
}

func (e *Error) Error() string {
	s := ""
	if e.Line > 0 {
		s = strconv.Itoa(e.Line)
		if e.Col > 0 {
			s += ":" + strconv.Itoa(e.Col)
		}
		s += ": "
	}
	if e.Path != "" {
		s += e.Path + ": "
	}
	return s + e.Msg
}

// at is an error at n's position; a nil n (a JSON spec has no nodes) gives none.
func at(n *yaml.Node, path, msg string) *Error {
	if n == nil {
		return &Error{Path: path, Msg: msg}
	}
	return &Error{Line: n.Line, Col: n.Column, Path: path, Msg: msg}
}

var (
	nameRe   = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)
	validKey = []string{"query", "variables", "operation"}
	coreTags = map[string]bool{"!!str": true, "!!int": true, "!!float": true, "!!bool": true, "!!null": true, "!!map": true, "!!seq": true}
	nullText = map[string]bool{"": true, "~": true, "null": true, "Null": true, "NULL": true}
	bom      = []byte("\xEF\xBB\xBF")

	// The numbers of the YAML 1.2 core schema, and a wider shape for text that looks like a number.  The library's own resolver also
	// reads 0123 as octal, 1_000, 0b101, 0X1F and -0x1f as numbers, and turns an integer past int64 into a float or a string.
	leadZeroRe = regexp.MustCompile(`^[-+]?0[0-9]+$`)
	intRe      = regexp.MustCompile(`^[-+]?[0-9]+$`)
	octRe      = regexp.MustCompile(`^0o[0-7]+$`)
	hexRe      = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	floatRe    = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
	infNanRe   = regexp.MustCompile(`^([-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$`)
	numLikeRe  = regexp.MustCompile(`^[-+]?(0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*(\.[0-9_]*)?([eE][-+]?[0-9_]+)?|\.[0-9][0-9_]*([eE][-+]?[0-9_]+)?)$`)
)

func tooLarge() *Error {
	return &Error{Msg: "file is larger than " + strconv.Itoa(MaxBytes) + " bytes; send a smaller query", Limit: true}
}

// Load returns the query in src: GraphQL text as it is, or the spec that Detect found.
func Load(src []byte) (*Query, error) {
	if len(src) > MaxBytes {
		return nil, tooLarge()
	}
	if !Detect(src) {
		return &Query{Doc: string(src), Form: "graphql"}, nil
	}
	return Parse(src)
}

// Parse reads src as a spec.  The error is nil or an *Error.
func Parse(src []byte) (q *Query, err error) {
	if len(src) > MaxBytes {
		return nil, tooLarge()
	}
	defer func() {
		if r := recover(); r != nil { // a fault inside the YAML library is a refusal, never a crash
			q, err = nil, &Error{Msg: "the YAML reader failed on this input; simplify the file"}
		}
	}()
	if body := bytes.TrimPrefix(src, bom); json.Valid(body) {
		return parseJSON(body) // JSON is not read as YAML: the YAML reader rewrites some of it
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc, extra yaml.Node
	if derr := dec.Decode(&doc); derr != nil {
		if errors.Is(derr, io.EOF) {
			return nil, &Error{Line: 1, Msg: "empty file; write a mapping with the key query"}
		}
		return nil, libError(derr)
	}
	if derr := dec.Decode(&extra); !errors.Is(derr, io.EOF) {
		if derr != nil {
			return nil, libError(derr)
		}
		return nil, &Error{Line: extra.Line, Col: extra.Column, Msg: "second document; one query per call, keep a single document"}
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		n := &doc
		if len(doc.Content) == 1 {
			n = doc.Content[0]
		}
		return nil, at(n, "", "the file is not a mapping; write query: with the GraphQL text")
	}
	root := doc.Content[0]
	w := &walker{src: src, hasBang: bytes.IndexByte(src, '!') >= 0}
	if werr := w.value(root, "", 0); werr != nil {
		return nil, werr
	}
	if w.b.Len() > maxJSON {
		return nil, &Error{Msg: "the file is larger than " + strconv.Itoa(maxJSON) + " bytes as JSON", Limit: true}
	}
	tree, terr := strictjson.Decode([]byte(w.b.String()), MaxDepth)
	m, ok := tree.(map[string]any)
	if terr != nil || !ok {
		return nil, &Error{Msg: "the file is not a strict JSON object after reading"}
	}
	fields := make([]field, 0, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		fields = append(fields, field{root.Content[i].Value, root.Content[i], root.Content[i+1]})
	}
	return schema(m, fields, root, "yaml")
}

// parseJSON reads a file that is valid JSON with the strict JSON reader: strings, surrogate pairs and numbers stay as written (a
// number is kept as its text, as in --vars).
func parseJSON(body []byte) (*Query, error) {
	tree, err := strictjson.Decode(body, MaxDepth)
	switch {
	case errors.Is(err, strictjson.ErrDuplicate):
		return nil, &Error{Msg: "duplicate key; keep one"}
	case errors.Is(err, strictjson.ErrDepth):
		return nil, &Error{Msg: "nesting deeper than " + strconv.Itoa(MaxDepth) + " levels; flatten the structure"}
	case err != nil:
		return nil, &Error{Msg: "the file is not valid JSON in UTF-8"}
	}
	m, ok := tree.(map[string]any)
	if !ok {
		return nil, &Error{Msg: "the file is not a mapping; write query: with the GraphQL text"}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // a JSON object has no order; sorted, so the same file always gets the same refusal
	fields := make([]field, len(keys))
	for i, k := range keys {
		fields[i].key = k
	}
	return schema(m, fields, nil, "json")
}

// libError turns the YAML library's message into an Error: its line number, and its text cleaned and capped.  The library's texts are
// fixed sentences, except the one that names an unknown anchor.
func libError(err error) *Error {
	msg := strings.TrimPrefix(sanitize.String(err.Error(), 200), "yaml: ")
	if strings.Contains(msg, "unknown anchor") { // the library names the anchor; that is text from the file
		return &Error{Msg: "alias to an unknown anchor; aliases are not supported, write the value out where it is used"}
	}
	e := &Error{Msg: msg}
	if rest, ok := strings.CutPrefix(msg, "line "); ok {
		if num, text, ok := strings.Cut(rest, ": "); ok {
			if n, aerr := strconv.Atoi(num); aerr == nil {
				e.Line, e.Msg = n, text
			}
		}
	}
	return e
}

type walker struct {
	b       strings.Builder
	src     []byte
	hasBang bool // the source has a "!" somewhere; when not, no node can carry the non-specific tag
	ix      *srcIndex
}

// srcIndex maps a node's line and column to the character in the source.  The library resolves the non-specific tag "!" away: the node
// of "! 12" is the integer 12 with no sign of a tag, but its position is the position of the "!".
type srcIndex struct {
	src   []byte
	off   []int // byte offset of every character, after a leading BOM
	lines []int // index in off of the first character of every line
}

func newSrcIndex(src []byte) *srcIndex {
	src = bytes.TrimPrefix(src, bom) // the library does not count it
	ix := &srcIndex{src: src, off: make([]int, 0, len(src)), lines: []int{0}}
	for i := 0; i < len(src); {
		r, size := utf8.DecodeRune(src[i:])
		ix.off = append(ix.off, i)
		i += size
		if r == '\r' && i < len(src) && src[i] == '\n' { // CR LF is one line break
			ix.off = append(ix.off, i)
			i++
		}
		if r == '\n' || r == '\r' || r == 0x85 || r == 0x2028 || r == 0x2029 {
			ix.lines = append(ix.lines, len(ix.off))
		}
	}
	return ix
}

// byteAt is the first byte of the character at a 1-based line and column, or 0.
func (ix *srcIndex) byteAt(line, col int) byte {
	if line < 1 || line > len(ix.lines) || col < 1 {
		return 0
	}
	k := ix.lines[line-1] + col - 1
	if k >= len(ix.off) {
		return 0
	}
	return ix.src[ix.off[k]]
}

// bang is true when n carries the non-specific tag "!".  A plain, quoted or block scalar, or a collection, never starts with "!", and
// a tag written as !!str or !<...> sets TaggedStyle; so a "!" at the node's position, with no TaggedStyle, is that tag.
func (w *walker) bang(n *yaml.Node) bool {
	if !w.hasBang || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	if w.ix == nil {
		w.ix = newSrcIndex(w.src)
	}
	return w.ix.byteAt(n.Line, n.Column) == '!'
}

// plain is true for a scalar written without quotes, a block style or a tag: the kind whose type the reader has to guess.
func plain(n *yaml.Node) bool {
	return n.Style&(yaml.TaggedStyle|yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0
}

const bangMsg = "the non-specific tag !; remove it, and write the value in double quotes if it is text"

func (w *walker) str(s string) {
	j, err := sanitize.Marshal(s)
	if err != nil {
		j = []byte(`""`)
	}
	w.b.Write(j)
}

func (w *walker) value(n *yaml.Node, path string, depth int) *Error {
	if n.Kind == yaml.AliasNode {
		return at(n, path, "alias; aliases are not supported, write the value out where it is used")
	}
	if n.Anchor != "" {
		return at(n, path, "anchor; anchors are not supported, write the value out where it is used")
	}
	if w.bang(n) {
		return at(n, path, bangMsg)
	}
	short := n.ShortTag()
	if n.Style&yaml.TaggedStyle != 0 && !coreTags[short] {
		return at(n, path, "tag is not allowed; allowed tags are !!str !!int !!float !!bool !!null !!map !!seq, remove it")
	}
	switch n.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		if depth >= MaxDepth {
			return at(n, path, "nesting deeper than "+strconv.Itoa(MaxDepth)+" levels; flatten the structure")
		}
		if (n.Kind == yaml.MappingNode) != (short == "!!map") || (n.Kind == yaml.SequenceNode) != (short == "!!seq") {
			return at(n, path, "the tag does not match the collection")
		}
		if n.Kind == yaml.SequenceNode {
			return w.sequence(n, path, depth)
		}
		return w.mapping(n, path, depth)
	case yaml.ScalarNode:
		return w.scalar(n, path, short)
	}
	return at(n, path, "unsupported YAML node")
}

func (w *walker) sequence(n *yaml.Node, path string, depth int) *Error {
	w.b.WriteByte('[')
	for i, c := range n.Content {
		if i > 0 {
			w.b.WriteByte(',')
		}
		if err := w.value(c, path, depth+1); err != nil {
			return err
		}
	}
	w.b.WriteByte(']')
	return nil
}

func (w *walker) mapping(n *yaml.Node, path string, depth int) *Error {
	w.b.WriteByte('{')
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if w.bang(k) {
			return at(k, path, bangMsg)
		}
		key, err := keyOf(k, path)
		if err != nil {
			return err
		}
		if seen[key] {
			return at(k, path, "duplicate key; keep one")
		}
		seen[key] = true
		if i > 0 {
			w.b.WriteByte(',')
		}
		w.str(key)
		w.b.WriteByte(':')
		child := path
		if path == "" && slices.Contains(validKey, key) { // only a top-level field name is repeated; a key from the file is not
			child = key
		}
		if err := w.value(v, child, depth+1); err != nil {
			return err
		}
	}
	w.b.WriteByte('}')
	return nil
}

// keyOf is the string a mapping key stands for.  A key is a plain or quoted string; true, 12, 1_000 and null are refused as keys.
func keyOf(k *yaml.Node, path string) (string, *Error) {
	switch {
	case k.Kind == yaml.AliasNode:
		return "", at(k, path, "alias; aliases are not supported")
	case k.Anchor != "":
		return "", at(k, path, "anchor; anchors are not supported")
	case k.Kind != yaml.ScalarNode:
		return "", at(k, path, "a key that is a mapping or a list; keys are strings")
	}
	switch short := k.ShortTag(); {
	case short == "!!merge":
		return "", at(k, path, "merge key <<; merge keys are not supported, write the keys out")
	case (short == "!!str" || (short == "!!timestamp" && k.Style&yaml.TaggedStyle == 0)) && !(plain(k) && numLikeRe.MatchString(k.Value)):
		return k.Value, nil
	}
	return "", at(k, path, "a key that is not a string; write it in double quotes")
}

func (w *walker) scalar(n *yaml.Node, path, short string) *Error {
	bad := func(msg string) *Error { return at(n, path, msg) }
	if short == "!!str" || short == "!!timestamp" {
		if !plain(n) || !numLikeRe.MatchString(n.Value) {
			w.str(n.Value) // an untagged timestamp is text in the core schema
			return nil
		}
		short = "!!float" // looks like a number but the library did not take it for one: out of range, or a form the core schema lacks
	}
	switch short {
	case "!!null":
		if !nullText[n.Value] {
			return bad("the tag !!null is on text that is not null")
		}
		w.b.WriteString("null")
	case "!!bool":
		switch strings.ToLower(n.Value) {
		case "true":
			w.b.WriteString("true")
		case "false":
			w.b.WriteString("false")
		default:
			return bad("the tag !!bool is on text that is not a boolean; write true or false")
		}
	case "!!int", "!!float":
		return w.number(n, path, short)
	default:
		return bad("unsupported scalar type; write the value in double quotes")
	}
	return nil
}

const (
	quoteHint   = "; write it in double quotes if it is text"
	notCoreMsg  = "a number in a form the YAML 1.2 core schema does not define (underscore, 0b, 0X, signed hex or another form)" + quoteHint
	leadZeroMsg = "a number with a leading zero, which readers take as octal or as decimal" + quoteHint + ", or write octal as 0o17"
)

// number writes an integer or a float as JSON, typed by the core-schema patterns.  Integers are decimal, 0o octal or 0x hex and must
// fit int64; floats must be finite.  Anything else that looks like a number is refused.  short is !!int only for an integer.
func (w *walker) number(n *yaml.Node, path, short string) *Error {
	t := n.Value
	integer := func(digits string, base int) *Error {
		i, err := strconv.ParseInt(digits, base, 64)
		if err != nil {
			return at(n, path, "integer outside the int64 range"+quoteHint)
		}
		w.b.WriteString(strconv.FormatInt(i, 10))
		return nil
	}
	switch {
	case leadZeroRe.MatchString(t):
		return at(n, path, leadZeroMsg)
	case intRe.MatchString(t):
		return integer(t, 10)
	case octRe.MatchString(t):
		return integer(t[2:], 8)
	case hexRe.MatchString(t):
		return integer(t[2:], 16)
	case short == "!!int":
		return at(n, path, notCoreMsg)
	case floatRe.MatchString(t):
		f, err := strconv.ParseFloat(t, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return at(n, path, "number outside the float64 range"+quoteHint)
		}
		w.b.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
		return nil
	case infNanRe.MatchString(t):
		return at(n, path, "NaN and infinity are not allowed")
	}
	return at(n, path, notCoreMsg)
}

// field is a top-level key of the file with its nodes; a JSON spec has no nodes, so k and v are nil.
type field struct {
	key  string
	k, v *yaml.Node
}

// schema checks the decoded file m against the three keys.  Positions come from the parsed tree, when there is one.
func schema(m map[string]any, fields []field, root *yaml.Node, form string) (*Query, error) {
	q := &Query{Form: form}
	have := false
	for _, f := range fields {
		k, v := f.k, f.v
		switch f.key {
		case "query":
			doc, e := queryText(m["query"], v)
			if e != nil {
				return nil, e
			}
			q.Doc, have = doc, true
		case "variables":
			obj, isMap := m["variables"].(map[string]any)
			if !isMap {
				return nil, at(v, "variables", "must be a mapping; write variables: { name: value, }")
			}
			vj, merr := sanitize.Marshal(obj)
			if merr != nil {
				return nil, at(v, "variables", "cannot be written as JSON")
			}
			if _, cerr := strictjson.Compact(vj, config.MaxVariablesDepth); cerr != nil {
				return nil, at(v, "variables", "nested deeper than "+strconv.Itoa(config.MaxVariablesDepth)+" levels")
			}
			if len(vj) > config.MaxVariablesBytes {
				return nil, at(v, "variables", "larger than "+strconv.Itoa(config.MaxVariablesBytes)+" bytes")
			}
			q.Variables = vj
		case "operation":
			name, isStr := m["operation"].(string)
			if !isStr || !nameRe.MatchString(name) {
				return nil, at(v, "operation", `must be a GraphQL name such as "Issues"`)
			}
			q.Operation = name
		default:
			return nil, at(k, "", "unknown field (valid: "+strings.Join(validKey, ", ")+")"+suggest(f.key))
		}
	}
	if !have {
		return nil, at(root, "", "missing field query; write query: with the GraphQL text")
	}
	return q, nil
}

func queryText(v any, n *yaml.Node) (string, *Error) {
	var doc string
	switch t := v.(type) {
	case string:
		doc = t
	case []any:
		lines := make([]string, len(t))
		for i, e := range t {
			s, ok := e.(string)
			if !ok {
				item := n
				if n != nil {
					item = n.Content[i]
				}
				return "", at(item, "query["+strconv.Itoa(i)+"]", "must be a string; a list holds one line of text per item")
			}
			lines[i] = s
		}
		doc = strings.Join(lines, "\n")
	default:
		return "", at(n, "query", `must be a string or a list of strings; write query: "{ ... }"`)
	}
	if strings.TrimSpace(doc) == "" {
		return "", at(n, "query", "is empty; write the GraphQL text")
	}
	return doc, nil
}

// maxKeyDistance is how far a first key may be from query, variables or operation and still read as a misspelling of it.  An
// adjacent transposition (qeury) costs 2.
const maxKeyDistance = 2

// nearKey is true when key is a valid key or a misspelling of one: within maxKeyDistance edits of it, ignoring case.  The length
// check keeps a long word from reaching the edit-distance loop.
func nearKey(key string) bool {
	k := strings.ToLower(key)
	for _, v := range validKey {
		if len(k) >= len(v)-maxKeyDistance && len(k) <= len(v)+maxKeyDistance && distance(k, v) <= maxKeyDistance {
			return true
		}
	}
	return false
}

// suggest is `; did you mean "query"?` for a key within edit distance 2 of a valid one, or "".
func suggest(key string) string {
	best, bestD := "", maxKeyDistance+1
	for _, v := range validKey {
		if d := distance(strings.ToLower(key), v); d < bestD {
			best, bestD = v, d
		}
	}
	if best == "" {
		return ""
	}
	return "; did you mean " + strconv.Quote(best) + "?"
}

// distance is the Levenshtein edit distance of two strings, by bytes.
func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// VariableNames lists the top-level variable names, sorted.
func (q *Query) VariableNames() []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(q.Variables, &m) != nil {
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Detect decides from the content whether src is a spec or GraphQL.  It is a spec when, after blanks and comments, it starts with
// a "---" line, or with a mapping whose first key is query, variables or operation, or a misspelling of one (within
// maxKeyDistance edits, ignoring case, so querry: and Varibles: read as a spec with a mistake, which Parse then reports with a
// suggestion): written bare or quoted, with or without the braces.  Without braces, a name followed by a colon at the start of the
// file is never GraphQL, which has no document that starts that way.  Inside braces the colon must also be followed by something
// that cannot start a GraphQL name, which keeps the shorthand query "{ query: projects { id } }", where query is an alias, on the
// GraphQL side, and so is "{ quer: projects { id } }".  Everything else is GraphQL.
func Detect(src []byte) bool {
	src = bytes.TrimPrefix(src, []byte("\xEF\xBB\xBF"))
	i := skipBlank(src, 0)
	if i >= len(src) {
		return false
	}
	if bytes.HasPrefix(src[i:], []byte("---")) && (i+3 == len(src) || strings.IndexByte(" \t\r\n", src[i+3]) >= 0) {
		return true
	}
	braced := src[i] == '{'
	if braced {
		i = skipBlank(src, i+1)
	}
	key, j := readKey(src, i)
	if !nearKey(key) {
		return false
	}
	for j < len(src) && src[j] == ' ' {
		j++
	}
	if j >= len(src) || src[j] != ':' {
		return false
	}
	if !braced {
		return true
	}
	k := skipBlank(src, j+1)
	for k < len(src) && src[k] == ',' { // a comma is white space in GraphQL: "{ quer: , a }" is an alias of a
		k = skipBlank(src, k+1)
	}
	if k >= len(src) {
		return true
	}
	c := src[k]
	return !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')
}

// readKey reads a bare or quoted key at src[i:] and returns it with the index after it; "" when there is none.
func readKey(src []byte, i int) (string, int) {
	if i < len(src) && (src[i] == '"' || src[i] == '\'') {
		q := src[i]
		j := i + 1
		for j < len(src) && src[j] != q && src[j] != '\\' && src[j] != '\n' {
			j++
		}
		if j >= len(src) || src[j] != q {
			return "", i
		}
		return string(src[i+1 : j]), j + 1
	}
	j := i
	for j < len(src) && (src[j] == '_' || src[j] >= '0' && src[j] <= '9' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z') {
		j++
	}
	return string(src[i:j]), j
}

// skipBlank skips spaces, tabs, line ends and # comments.
func skipBlank(src []byte, i int) int {
	for i < len(src) {
		switch src[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		default:
			return i
		}
	}
	return i
}
