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
	"strconv"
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

// String returns a single-line, control-free, length-capped rendering of s.  limit counts code points; at most
// limit are kept and a truncation marker is appended.  A backslash is left as it is: this is a display guard,
// not a serialization format.  Invalid UTF-8 bytes are escaped as \xNN.
func String(s string, limit int) string {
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
		case unicode.IsPrint(r):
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
