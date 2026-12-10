// SPDX-License-Identifier: Apache-2.0

// Package yamlspec reads the query file given to `query -f`.  The file is GraphQL text, or a spec in YAML or JSON that carries the
// query: a mapping with the keys query (a string, or a list of strings joined with line feeds), variables (a mapping) and
// operation (a name).  KYAML, the always-flow, double-quoted style, is the recommended way to write one, but any YAML or JSON
// that stays inside the rules below is accepted.
//
// The YAML is decoded by go.yaml.in/yaml/v3 into a yaml.Node tree, never into Go values, and this package walks the tree itself
// and writes the JSON.  It refuses what could surprise or hurt: a second document, anchors, aliases and merge keys (so no
// expansion bomb can start), tags outside the core schema, keys that are not strings, duplicate keys, NaN and infinity, integers
// outside int64, nesting deeper than MaxDepth and a file larger than MaxBytes.  Untagged scalars follow the core schema, so no
// and on stay strings.  The JSON then goes through internal/strictjson into the three known keys; anything else is an error.
//
// Every error names the line and column when the YAML gives them and the path of the value, such as variables.filter.severity.
package yamlspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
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

// Error is a refusal.  Line and Col are 1-based and 0 when the YAML gave none; Path is the dotted path of the value.  Limit marks
// a size refusal, which has no position.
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

func at(n *yaml.Node, path, msg string) *Error {
	return &Error{Line: n.Line, Col: n.Column, Path: path, Msg: msg}
}

// show is input text made safe for a message: at most 40 characters, ASCII-escaped, in double quotes.
func show(s string) string {
	if utf8.RuneCountInString(s) > 40 {
		s = string([]rune(s)[:40]) + "..."
	}
	return strconv.QuoteToASCII(s)
}

var (
	nameRe   = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)
	validKey = []string{"query", "variables", "operation"}
	coreTags = map[string]bool{"!!str": true, "!!int": true, "!!float": true, "!!bool": true, "!!null": true, "!!map": true, "!!seq": true}
	nullText = map[string]bool{"": true, "~": true, "null": true, "Null": true, "NULL": true}
)

// Load returns the query in src: GraphQL text as it is, or the spec that Detect found.
func Load(src []byte) (*Query, error) {
	if !Detect(src) {
		return &Query{Doc: string(src), Form: "graphql"}, nil
	}
	return Parse(src)
}

// Parse reads src as a spec.  The error is nil or an *Error.
func Parse(src []byte) (q *Query, err error) {
	if len(src) > MaxBytes {
		return nil, &Error{Msg: "file is larger than " + strconv.Itoa(MaxBytes) + " bytes; send a smaller query", Limit: true}
	}
	defer func() {
		if r := recover(); r != nil { // a fault inside the YAML library is a refusal, never a crash
			q, err = nil, &Error{Msg: "the YAML reader failed on this input; simplify the file"}
		}
	}()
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
	w := &walker{}
	if werr := w.value(root, "", 0); werr != nil {
		return nil, werr
	}
	if w.b.Len() > maxJSON {
		return nil, &Error{Msg: "the file is larger than " + strconv.Itoa(maxJSON) + " bytes as JSON", Limit: true}
	}
	form := "yaml"
	if json.Valid(src) {
		form = "json"
	}
	return schema([]byte(w.b.String()), root, form)
}

// libError turns the YAML library's message into an Error: its line number, and its text cleaned and capped.
func libError(err error) *Error {
	msg := strings.TrimPrefix(sanitize.String(err.Error(), 200), "yaml: ")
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

type walker struct{ b strings.Builder }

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
	short := n.ShortTag()
	if n.Style&yaml.TaggedStyle != 0 && !coreTags[short] {
		return at(n, path, "tag "+show(n.Tag)+"; allowed tags are !!str !!int !!float !!bool !!null !!map !!seq, remove it")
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
		if err := w.value(c, path+"["+strconv.Itoa(i)+"]", depth+1); err != nil {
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
		key, err := keyOf(k, path)
		if err != nil {
			return err
		}
		if seen[key] {
			return at(k, path, "duplicate key "+show(key)+"; keep one")
		}
		seen[key] = true
		if i > 0 {
			w.b.WriteByte(',')
		}
		w.str(key)
		w.b.WriteByte(':')
		seg := show(key)
		seg = seg[1 : len(seg)-1] // the key without its quotes, ASCII-escaped
		child := seg
		if path != "" {
			child = path + "." + seg
		}
		if err := w.value(v, child, depth+1); err != nil {
			return err
		}
	}
	w.b.WriteByte('}')
	return nil
}

// keyOf is the string a mapping key stands for.  A key is a plain or quoted string; true, 12 and null are refused as keys.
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
	case short == "!!str" || (short == "!!timestamp" && k.Style&yaml.TaggedStyle == 0):
		return k.Value, nil
	}
	return "", at(k, path, "key "+show(k.Value)+" is not a string; write it in double quotes")
}

func (w *walker) scalar(n *yaml.Node, path, short string) *Error {
	bad := func(msg string) *Error { return at(n, path, msg) }
	switch short {
	case "!!str", "!!timestamp": // an untagged timestamp is text in the core schema
		w.str(n.Value)
	case "!!null":
		if !nullText[n.Value] {
			return bad("the value " + show(n.Value) + " is not null")
		}
		w.b.WriteString("null")
	case "!!bool":
		switch strings.ToLower(n.Value) {
		case "true":
			w.b.WriteString("true")
		case "false":
			w.b.WriteString("false")
		default:
			return bad("the value " + show(n.Value) + " is not a boolean; write true or false")
		}
	case "!!int":
		var i int64
		if n.Decode(&i) != nil {
			return bad("integer " + show(n.Value) + " is outside the int64 range or malformed; write it as a string")
		}
		w.b.WriteString(strconv.FormatInt(i, 10))
	case "!!float":
		var f float64
		if n.Decode(&f) != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return bad("number " + show(n.Value) + " is not a finite float64; NaN and infinity are not allowed")
		}
		w.b.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
	default:
		return bad("unsupported scalar type " + show(short))
	}
	return nil
}

// schema checks the JSON of the whole file against the three keys.  Positions come from the parsed tree.
func schema(js []byte, root *yaml.Node, form string) (*Query, error) {
	tree, err := strictjson.Decode(js, MaxDepth)
	m, ok := tree.(map[string]any)
	if err != nil || !ok {
		return nil, &Error{Msg: "the file is not a strict JSON object after reading"}
	}
	q := &Query{Form: form}
	have := false
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		switch k.Value {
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
			return nil, at(k, "", "unknown field "+show(k.Value)+" (valid: "+strings.Join(validKey, ", ")+")"+suggest(k.Value))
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
				return "", at(n.Content[i], "query["+strconv.Itoa(i)+"]", "must be a string; a list holds one line of text per item")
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

// suggest is `; did you mean "query"?` for a key within edit distance 2 of a valid one, or "".
func suggest(key string) string {
	best, bestD := "", 3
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
// a "---" line, or with a mapping whose first key is query, variables or operation: written bare or quoted, with or without the
// braces.  Inside braces the colon must also be followed by something that cannot start a GraphQL name, which keeps the shorthand
// query "{ query: projects { id } }", where query is an alias, on the GraphQL side.  Everything else is GraphQL.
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
	if !(key == "query" || key == "variables" || key == "operation") {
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
