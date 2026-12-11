// SPDX-License-Identifier: Apache-2.0

// Package sanitize is the one sanitizer for every external string that reaches a log line, an error message or the
// terminal, and the post-encode step that makes JSON pure ASCII.
//
// External strings are Wiz data, response bodies, params, file names, template text, the gateway Via header and the
// IdP verification URI.  Everything that is not printable text is escaped, so a payload can neither forge a log
// line (LF, CR, U+2028, U+2029) nor drive the terminal (ESC and other C0 and C1 controls) nor reorder displayed
// text (bidi controls).
package sanitize

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Default limits.
const (
	DefaultLimit = 200  // general strings
	BodyLimit    = 4096 // a surfaced 4xx body
	truncMark    = "...[truncated]"
)

const hexDigits = "0123456789abcdef"

func escRune(b *bytes.Buffer, r rune) {
	switch {
	case r < 0x100:
		b.WriteString(`\x`)
		b.WriteByte(hexDigits[r>>4])
		b.WriteByte(hexDigits[r&0xf])
	case r < 0x10000:
		b.WriteString(`\u`)
		writeHex(b, uint32(r), 4)
	default:
		b.WriteString(`\U`)
		writeHex(b, uint32(r), 8)
	}
}

func writeHex(b *bytes.Buffer, v uint32, digits int) {
	for i := digits - 1; i >= 0; i-- {
		b.WriteByte(hexDigits[(v>>(4*uint(i)))&0xf])
	}
}

// hidden reports a printable code point that renders as nothing or changes how neighbouring text is shown: the variation
// selectors, the other default-ignorable code points (fillers, the combining grapheme joiner, the Mongolian free variation
// selectors, tag characters) and the braille blank.  unicode.IsPrint accepts all of them, so they are escaped here.
func hidden(r rune) bool {
	return r == 0x2800 || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// String returns a single-line, control-free, length-capped rendering of s.  limit counts code points; at most
// limit are kept and a truncation marker is appended.  A backslash is left as it is: this is a display guard,
// not a serialization format.  Invalid UTF-8 bytes are escaped as \xNN.  Invisible code points are escaped like controls.
func String(s string, limit int) string { return render(s, limit, false) }

// Cell is String for one cell of a tab-separated table, whose reader is a program and not a person: a backslash is escaped as
// \x5c, so the escape notation is reversible (a real tab and the text \x09 no longer print alike), and a first character that
// a spreadsheet reads as a formula (= + - @) or that opens a quoted field in a csv reader (") is escaped too.
func Cell(s string, limit int) string {
	out := render(s, limit, true)
	if out != "" && strings.IndexByte("=+-@\"", out[0]) >= 0 {
		var b bytes.Buffer
		escRune(&b, rune(out[0]))
		return b.String() + out[1:]
	}
	return out
}

// render is renderSlow with a shortcut for the common case: a string of printable ASCII within the limit (and without a backslash when
// that is escaped) is returned as it is, which is exactly what the loop below would build from it, without building it.
func render(s string, limit int, escapeBackslash bool) string {
	if len(s) <= limit {
		plain := true
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x20 || c > 0x7e || (escapeBackslash && c == '\\') {
				plain = false
				break
			}
		}
		if plain {
			return s
		}
	}
	return renderSlow(s, limit, escapeBackslash)
}

func renderSlow(s string, limit int, escapeBackslash bool) string {
	var b bytes.Buffer
	n := 0
	cut := false
	for i := 0; i < len(s); {
		if n >= limit {
			cut = true
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			escRune(&b, rune(s[i]))
		case r == '\\' && escapeBackslash:
			escRune(&b, r)
		case unicode.IsPrint(r) && !hidden(r):
			b.WriteRune(r)
		default:
			escRune(&b, r)
		}
		i += size
		n++
	}
	if cut {
		b.WriteString(truncMark)
	}
	return b.String()
}

// Short is String with the default 200-character limit.
func Short(s string) string { return String(s, DefaultLimit) }

// ASCIIJSON rewrites valid JSON text so that it contains only ASCII: every non-ASCII character (which in valid JSON
// can only be inside a string) becomes \uXXXX, with surrogate pairs for characters above U+FFFF.  encoding/json does
// not do this by default.  The input must be valid UTF-8 JSON; invalid bytes become �.
func ASCIIJSON(in []byte) []byte {
	ascii := true
	for _, c := range in {
		if c >= 0x7f { // DEL is a control character: in valid JSON it can only be inside a string
			ascii = false
			break
		}
	}
	if ascii {
		return in
	}
	out := make([]byte, 0, len(in)+len(in)/8)
	for i := 0; i < len(in); {
		c := in[i]
		if c < 0x7f {
			out = append(out, c)
			i++
			continue
		}
		r, size := utf8.DecodeRune(in[i:])
		i += size
		if r == utf8.RuneError {
			r = 0xFFFD
		}
		if r >= 0x10000 {
			r -= 0x10000
			out = appendU(out, 0xD800+(r>>10))
			out = appendU(out, 0xDC00+(r&0x3ff))
			continue
		}
		out = appendU(out, r)
	}
	return out
}

// ErrJSONText is the refusal of AppendJSON for text that is not well-formed JSON; ErrJSONTooLarge is its refusal when the output
// would pass the limit.
var (
	ErrJSONText     = errors.New("sanitize: text is not well-formed JSON")
	ErrJSONTooLarge = errors.New("sanitize: JSON output is too large")
)

// AppendJSON appends the JSON text src to dst in one pass: insignificant white space is dropped, with indent every element goes on
// its own line and a level is two spaces (the layout of json.Indent with no prefix), and every non-ASCII character in a string becomes
// \uXXXX as in ASCIIJSON.  It is json.Compact or json.Indent followed by ASCIIJSON without the intermediate copies.
//
// It is not a validator: src has to be JSON already (the transport decodes every response before it gets here).  It refuses, with
// ErrJSONText and dst unchanged, only what would otherwise reach the output as a raw control character or a non-ASCII byte: a control
// character other than JSON white space, white space inside a string, a non-ASCII byte outside a string, an unterminated string, or
// brackets that do not balance.
//
// max bounds what is appended, 0 for no bound: indenting adds two spaces per level of nesting to every line, so a small input of
// deeply nested arrays can make an output thousands of times larger.  Past max it stops with ErrJSONTooLarge and dst unchanged.  It
// checks once per token, so the memory in use can pass max by one token, a string that the caller has bounded or a line of
// indentation; an output that ends past max is refused all the same.
func AppendJSON(dst, src []byte, indent bool, max int) ([]byte, error) {
	start := len(dst)
	fail := func() ([]byte, error) { return dst[:start], ErrJSONText }
	depth := 0
	owed := false // a line break and indentation are due before the next token that is not a closing bracket
	open := false // the last token was an opening bracket
	line := func() {
		dst = append(dst, '\n')
		for i := 0; i < depth; i++ {
			dst = append(dst, ' ', ' ')
		}
	}
	for i := 0; i < len(src); {
		if max > 0 && len(dst)-start > max {
			return dst[:start], ErrJSONTooLarge
		}
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
			continue
		case c < 0x20 || c >= 0x7f:
			return fail()
		case c == '}' || c == ']':
			if depth == 0 {
				return fail()
			}
			depth--
			if indent && !open {
				line()
			}
			dst = append(dst, c)
			owed, open = false, false
			i++
			continue
		}
		if owed || open {
			if indent {
				line()
			}
			owed, open = false, false
		}
		switch c {
		case '{', '[':
			dst = append(dst, c)
			depth++
			open = true
			i++
		case ',':
			dst = append(dst, c)
			owed = true
			i++
		case ':':
			dst = append(dst, c)
			if indent {
				dst = append(dst, ' ')
			}
			i++
		case '"':
			dst = append(dst, '"')
			i++
			closed := false
			for i < len(src) && !closed {
				j := i // copy the run of plain characters in one go
				for j < len(src) && src[j] >= 0x20 && src[j] < 0x7f && src[j] != '"' && src[j] != '\\' {
					j++
				}
				dst = append(dst, src[i:j]...)
				if i = j; i == len(src) {
					break
				}
				switch c = src[i]; {
				case c == '"':
					dst = append(dst, c)
					closed = true
					i++
				case c < 0x20:
					return fail()
				case c == '\\':
					if i+1 >= len(src) || src[i+1] < 0x20 || src[i+1] >= 0x7f {
						return fail()
					}
					dst = append(dst, c, src[i+1])
					i += 2
				default: // 0x7f and above
					r, size := utf8.DecodeRune(src[i:])
					i += size
					if r == utf8.RuneError {
						r = 0xFFFD
					}
					if r >= 0x10000 {
						r -= 0x10000
						dst = appendU(dst, 0xD800+(r>>10))
						dst = appendU(dst, 0xDC00+(r&0x3ff))
					} else {
						dst = appendU(dst, r)
					}
				}
			}
			if !closed {
				return fail()
			}
		default: // a number, true, false or null
			dst = append(dst, c)
			i++
		}
	}
	if depth != 0 {
		return fail()
	}
	if max > 0 && len(dst)-start > max {
		return dst[:start], ErrJSONTooLarge
	}
	return dst, nil
}

// ASCIIJSONLen is len(ASCIIJSON(in)) without building the result, so a caller can refuse an oversize page before it allocates it.
func ASCIIJSONLen(in []byte) int {
	n := 0
	for i := 0; i < len(in); {
		if in[i] < 0x7f {
			n++
			i++
			continue
		}
		r, size := utf8.DecodeRune(in[i:])
		i += size
		if r >= 0x10000 && r != utf8.RuneError {
			n += 12
		} else {
			n += 6
		}
	}
	return n
}

func appendU(out []byte, r rune) []byte {
	out = append(out, '\\', 'u')
	for s := 12; s >= 0; s -= 4 {
		out = append(out, hexDigits[(r>>uint(s))&0xf])
	}
	return out
}

// Marshal is json.Marshal without HTML escaping, post-encoded to pure ASCII.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return ASCIIJSON(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// JSONBlock pretty-prints already valid JSON (indent 2, key order kept) for a surfaced error body.  Every
// non-ASCII and control character inside strings is already escaped or escaped here, so the only raw control
// characters left are the structural newlines of the indentation.  json.Indent drops leading whitespace but copies
// TRAILING whitespace through, so a body of `{"a":1}` followed by CR or TAB would reach the terminal raw:
// the JSON whitespace after the value is trimmed first.  The result is length-capped.
func JSONBlock(raw []byte, limit int) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimRight(raw, " \t\r\n"), "", "  "); err != nil {
		return String(string(raw), limit)
	}
	text := string(ASCIIJSON(buf.Bytes()))
	if len(text) > limit {
		return text[:limit] + truncMark
	}
	return text
}

// Quote is strconv.Quote restricted to ASCII output, for the rare place that needs a quoted external value.
func Quote(s string) string { return strconv.QuoteToASCII(s) }

// Secrets the process holds.  netio registers every credential it sends, and Redact removes them from text that came back from
// the network, so a peer that reflects a header or a form field cannot make the program print it.
var (
	secretMu sync.Mutex
	secrets  []string
)

// minSecret is the shortest value that is registered: a shorter one would also match ordinary words.
const minSecret = 8

// RegisterSecret makes Redact remove s from now on.  A value shorter than minSecret is ignored.
func RegisterSecret(s string) {
	if len(s) < minSecret {
		return
	}
	secretMu.Lock()
	defer secretMu.Unlock()
	for _, have := range secrets {
		if have == s {
			return
		}
	}
	secrets = append(secrets, s)
}

// jwtShape matches the three base64url segments of a JWT, whatever its signature: a token this process does not know can
// still be echoed to it.
var jwtShape = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)

const redacted = "[redacted]"

// Redact replaces every registered secret and every JWT-shaped string in s.  Call it on the raw text, before it is truncated.
func Redact(s string) string {
	secretMu.Lock()
	known := append([]string(nil), secrets...)
	secretMu.Unlock()
	for _, k := range known {
		s = strings.ReplaceAll(s, k, redacted)
	}
	return jwtShape.ReplaceAllString(s, redacted)
}
