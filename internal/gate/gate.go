// SPDX-License-Identifier: Apache-2.0

// Package gate is the read-only gate.  It decides, from a parse and never from a substring
// search, whether a GraphQL document may be sent.  Only queries leave this process.
//
// Four stages, each fail-closed:
//
//  1. Byte pre-checks: size, valid UTF-8, no NUL or other control character except tab, LF and CR.
//  2. Lexical pre-scan with the gqlparser lexer: iterative, runs before any recursive code.  Token count, bracket
//     nesting, no non-ASCII character in a comment.
//  3. Parse with gqlparser's parser, parser.ParseQueryWithTokenLimit, never ParseQuery.  Parse only: no schema, no
//     validator.
//  4. AST allowlist: exactly one operation, its operation is query, and operationName is absent or equal to it.
//
// A panic in stages 2 to 4 is recovered and becomes a refusal.
//
// This package imports the standard library, our own internal packages, and only the gqlparser ast, gqlerror, lexer
// and parser packages.  It builds no text from data other than refusal messages.
package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"
	"github.com/vektah/gqlparser/v2/lexer"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/HanselGray/wiz-graph-client/internal/config"
	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
	"github.com/HanselGray/wiz-graph-client/internal/strictjson"
)

// parseFn is the parse step.  It is a variable only so that the panic-to-refusal rule can be tested by
// injection from this package's own tests; nothing outside the package can set it.
var parseFn = parser.ParseQueryWithTokenLimit

// prescanFn is the lexical pre-scan, a variable for the same reason.
var prescanFn = prescan

// marshalBody serializes the request body, a variable for the same reason.
var marshalBody = sanitize.Marshal

// Result describes an accepted document.
type Result struct {
	OperationName  string // "" for the anonymous shorthand
	Fragments      []string
	TokenCount     int
	DocumentBytes  int
	DocumentSHA256 string
}

func refuse(msg string) *wizerr.Error {
	return wizerr.New(wizerr.ReadOnlyRefused, "document refused: "+msg)
}

func limit(msg string) *wizerr.Error {
	return wizerr.New(wizerr.LimitExceeded, "document refused: "+msg)
}

// Check returns the Result for an accepted document or a *wizerr.Error.  Nothing is sent by this function.  The
// document is a Go string, which is immutable, so the gated bytes are the bytes that are serialized afterwards.
func Check(doc string, operationName *string) (res Result, err error) {
	// Stage 1: bytes.
	if len(doc) > config.MaxDocBytes {
		return Result{}, limit("larger than " + strconv.Itoa(config.MaxDocBytes) + " bytes")
	}
	if !utf8.ValidString(doc) {
		return Result{}, refuse("not valid UTF-8")
	}
	for i := 0; i < len(doc); i++ {
		c := doc[i]
		// C0 controls other than tab, LF and CR, and DEL.
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f {
			return Result{}, refuse("NUL or control character")
		}
	}
	// C1 controls (U+0080 to U+009F) are two bytes in UTF-8: 0xC2 0x80..0x9F.
	for i := 0; i+1 < len(doc); i++ {
		if doc[i] == 0xC2 && doc[i+1] >= 0x80 && doc[i+1] <= 0x9F {
			return Result{}, refuse("NUL or control character")
		}
	}

	// Stages 2 to 4, with panic recovery.
	var tokens int
	var op *ast.OperationDefinition
	var frags []string
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = refuse("internal parser failure")
			}
		}()
		src := &ast.Source{Name: "document", Input: doc}
		n, perr := prescanFn(src)
		if perr != nil {
			err = perr
			return
		}
		tokens = n
		qd, perr := parseFn(src, config.MaxTokens)
		if perr != nil {
			err = parseError(perr)
			return
		}
		if qd == nil || len(qd.Operations) != 1 {
			count := 0
			if qd != nil {
				count = len(qd.Operations)
			}
			err = refuse("exactly one operation is required, found " + strconv.Itoa(count))
			return
		}
		op = qd.Operations[0]
		if op.Operation != ast.Query {
			err = refuse("operation " + strconv.Quote(sanitize.String(string(op.Operation), 20)) + " is not allowed (only query)")
			return
		}
		for _, f := range qd.Fragments {
			frags = append(frags, f.Name)
		}
	}()
	if err != nil {
		return Result{}, err
	}
	if operationName != nil && (op.Name == "" || *operationName != op.Name) {
		return Result{}, refuse("operationName does not match the operation in the document")
	}
	sum := sha256.Sum256([]byte(doc))
	return Result{
		OperationName:  op.Name,
		Fragments:      frags,
		TokenCount:     tokens,
		DocumentBytes:  len(doc),
		DocumentSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

// prescan is stage 2: an iterative walk over the lexer.  It returns the token count.
func prescan(src *ast.Source) (int, error) {
	lx := lexer.New(src)
	count, depth := 0, 0
	var runes []rune // the document as runes, built only when a block string needs its closing run measured
	var prev lexer.Token
	var sig, sig2 lexer.Token // the last two tokens that are not comments
	for {
		tok, lerr := lx.ReadToken()
		if lerr != nil {
			return 0, refuse("lexical error at line " + strconv.Itoa(tok.Pos.Line) + ", column " + strconv.Itoa(tok.Pos.Column))
		}
		if tok.Kind == lexer.EOF {
			return count, nil
		}
		// Places where gqlparser is more lenient than the GraphQL specification and graphql-js, found by the differential
		// run against the reference gate.  A document that relies on any of them is refused: the lenient reading
		// is a place where the server's lexer could see different tokens than ours.
		if (prev.Kind == lexer.Int || prev.Kind == lexer.Float) && prev.Pos.End == tok.Pos.Start &&
			(tok.Kind == lexer.Name || tok.Kind == lexer.Int || tok.Kind == lexer.Float) {
			return 0, refuse("a number is immediately followed by a name or number")
		}
		if (tok.Kind == lexer.String || tok.Kind == lexer.BlockString) && depth == 0 {
			return 0, refuse("a string at the top level (a description) is not allowed")
		}
		// gqlparser tests the value of the token after "..." without checking that it is a Name, so a string whose text is "on"
		// acts as the keyword of an inline fragment.  The specification does not allow a string there.
		if (tok.Kind == lexer.String || tok.Kind == lexer.BlockString) && sig.Kind == lexer.Spread {
			return 0, refuse("a string directly after \"...\" is not allowed")
		}
		// Two more constructs that gqlparser accepts and graphql-core refuses.  Fragment variable definitions
		// are an experimental syntax, `fragment F($x: Int) on Q`: a "(" straight after the fragment's name at the top level (a
		// comment between the two does not hide it).  An unpaired surrogate escape in a string is refused as well.
		if tok.Kind == lexer.ParenL && depth == 0 && sig.Kind == lexer.Name && sig2.Kind == lexer.Name && sig2.Value == "fragment" {
			return 0, refuse("fragment variable definitions are not allowed")
		}
		if tok.Kind == lexer.String {
			if runes == nil {
				runes = []rune(src.Input)
			}
			if !stringEscapesAreSafe(runes, tok.Pos.Start, tok.Pos.End) {
				return 0, refuse("a string holds an unpaired surrogate escape")
			}
		}
		if tok.Kind == lexer.BlockString {
			// gqlparser closes a block string at the LAST three quotes of a run; the specification closes it at the first
			// three and starts a new string with the rest.  A closing run longer than three is refused.
			if runes == nil {
				runes = []rune(src.Input)
			}
			closeAt, run := tok.Pos.End-3, 0
			for i := closeAt; i >= 0 && i < len(runes) && runes[i] == '"'; i++ {
				run++
			}
			if run > 3 {
				return 0, refuse("a block string is closed by a run of more than three quotes")
			}
		}
		prev = tok
		if tok.Kind != lexer.Comment {
			sig2, sig = sig, tok
		}
		count++
		if count > config.MaxTokens {
			return 0, limit("more than " + strconv.Itoa(config.MaxTokens) + " tokens")
		}
		switch tok.Kind {
		case lexer.BraceL, lexer.ParenL, lexer.BracketL:
			depth++
			if depth > config.MaxNesting {
				return 0, limit("nesting deeper than " + strconv.Itoa(config.MaxNesting))
			}
		case lexer.BraceR, lexer.ParenR, lexer.BracketR:
			if depth == 0 {
				return 0, refuse("unbalanced brackets")
			}
			depth--
		case lexer.Comment:
			// A comment is not a string: a non-ASCII character in it (for example U+2028, which some lexers treat as a
			// line terminator) could let a parser that disagrees with ours see a second line.  Refused.
			if !isASCII(tok.Value) {
				return 0, refuse("non-ASCII character in a comment")
			}
		}
	}
}

// hexAt returns the value of the n hex digits that start at raw[i].
func hexAt(raw []rune, i, n int) (rune, bool) {
	if i < 0 || i+n > len(raw) {
		return 0, false
	}
	var v rune
	for _, c := range raw[i : i+n] {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | (c - '0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | (c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | (c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return v, true
}

// stringEscapesAreSafe judges the String token that spans runes[start:end].  A span that is not inside the document is
// refused rather than skipped: it cannot happen with the pinned gqlparser, and if it ever does the gate must not wave the token
// through unchecked.
func stringEscapesAreSafe(runes []rune, start, end int) bool {
	if start < 0 || start > end || end > len(runes) {
		return false
	}
	return surrogatesPaired(runes[start:end])
}

// surrogatesPaired reports whether every \uXXXX escape in the raw text of a quoted string keeps surrogates in valid pairs: a
// high surrogate (D800 to DBFF) must be followed immediately by a \u low surrogate (DC00 to DFFF), and a low surrogate may
// only follow a high one.  graphql-core refuses anything else; gqlparser turns it into a replacement character.  An escape
// that is not four hex digits is not judged here (the lexer refuses it).  The braced form \u{...} is refused when its value
// is a surrogate.
func surrogatesPaired(raw []rune) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			continue
		}
		i++ // the escaped character; this also steps over an escaped backslash
		if raw[i] != 'u' {
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '{' {
			j := i + 2
			var v rune
			for ; j < len(raw) && raw[j] != '}' && j-i-2 < 8; j++ {
				d, ok := hexAt(raw, j, 1)
				if !ok {
					return true
				}
				v = v<<4 | d
			}
			if v >= 0xD800 && v <= 0xDFFF {
				return false
			}
			i = j
			continue
		}
		v, ok := hexAt(raw, i+1, 4)
		if !ok {
			continue
		}
		switch {
		case v >= 0xD800 && v <= 0xDBFF:
			if i+11 <= len(raw) && raw[i+5] == '\\' && raw[i+6] == 'u' {
				if lo, ok := hexAt(raw, i+7, 4); ok && lo >= 0xDC00 && lo <= 0xDFFF {
					i += 10
					continue
				}
			}
			return false
		case v >= 0xDC00 && v <= 0xDFFF:
			return false
		}
		i += 4
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// parseError turns a parser error into a refusal with a bounded, sanitized reason.
func parseError(err error) error {
	var ge *gqlerror.Error
	reason := "parse error"
	if errors.As(err, &ge) {
		reason = sanitize.String(ge.Message, 80)
		if strings.HasPrefix(ge.Message, "exceeded ") {
			return limit(reason)
		}
	}
	return refuse(reason)
}

// requestBody is the exact shape of the JSON body: one object with query, variables and optionally
// operationName.  A batch (a JSON array) cannot be produced from this type.
type requestBody struct {
	Query         string          `json:"query"`
	Variables     json.RawMessage `json:"variables"`
	OperationName *string         `json:"operationName,omitempty"`
}

// BuildRequestBody gates the document and serializes the body exactly once.  variables is nil, the JSON text null, or
// a JSON object; anything else is refused.  The body is pure ASCII JSON, so the gated text equals the sent text.
func BuildRequestBody(query string, variables json.RawMessage, operationName *string) ([]byte, Result, error) {
	res, err := Check(query, operationName)
	if err != nil {
		return nil, Result{}, err
	}
	raw := json.RawMessage("null")
	if len(variables) > 0 {
		compact, cerr := strictjson.Compact(variables, config.MaxVariablesDepth)
		if cerr != nil {
			return nil, Result{}, refuse("variables are not strict JSON")
		}
		if s := string(compact); s != "null" && s[0] != '{' {
			return nil, Result{}, refuse("variables must be a JSON object or absent")
		}
		escaped := sanitize.ASCIIJSON(compact)
		if len(escaped) > config.MaxVariablesBytes {
			return nil, Result{}, limit("variables larger than " + strconv.Itoa(config.MaxVariablesBytes) + " bytes")
		}
		raw = escaped
	}
	body, merr := marshalBody(requestBody{Query: query, Variables: raw, OperationName: operationName})
	if merr != nil {
		return nil, Result{}, refuse("the request cannot be serialized")
	}
	return body, res, nil
}
