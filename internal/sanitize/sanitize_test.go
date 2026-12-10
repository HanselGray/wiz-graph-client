// SPDX-License-Identifier: Apache-2.0

package sanitize

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStringEscapesControls(t *testing.T) {
	cases := map[string]string{
		"a\x1b[31mred\x1b[0m":  `a\x1b[31mred\x1b[0m`,
		"line1\nline2":         `line1\x0aline2`,
		"cr\rlf":               `cr\x0dlf`,
		"nul\x00":              `nul\x00`,
		"c1\u0085":             `c1\x85`,
		"ls\u2028ps\u2029":     `ls\u2028ps\u2029`,
		"bidi\u202eoverride":   `bidi\u202eoverride`,
		"bom\ufeff":            `bom\ufeff`,
		"nbsp\u00a0space":      `nbsp\xa0space`,
		"astral\U0001f600":     "astral\U0001f600",
		"tab\there":            `tab\x09here`,
		"del\x7f":              `del\x7f`,
		"plain text é ü 中文 ok": "plain text é ü 中文 ok",
	}
	for in, want := range cases {
		if got := Short(in); got != want {
			t.Errorf("Short(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStringInvalidUTF8AndSurrogatesAreEscaped(t *testing.T) {
	got := Short("a\xffb\xc3")
	if got != `a\xffb\xc3` {
		t.Fatalf("%q", got)
	}
	if got := Short("\U0010ffff"); strings.ContainsRune(got, 0x10ffff) {
		t.Fatalf("unassigned astral rune not escaped: %q", got)
	}
}

func TestStringTruncates(t *testing.T) {
	s := strings.Repeat("x", 500)
	got := Short(s)
	if !strings.HasSuffix(got, "...[truncated]") || len(got) != 200+len("...[truncated]") {
		t.Fatalf("%d %q", len(got), got[len(got)-30:])
	}
	if got := String(strings.Repeat("é", 10), 4); got != "éééé...[truncated]" {
		t.Fatalf("limit counts code points: %q", got)
	}
	if got := String("abc", 3); got != "abc" {
		t.Fatalf("exactly at the limit must not be marked: %q", got)
	}
}

func TestASCIIJSON(t *testing.T) {
	in := []byte("{\"k\":\"é" + `\u00e9 \ud83d\ude00` + " 中\",\"d\":\"\x7f\"}")
	out := ASCIIJSON(in)
	for _, c := range out {
		if c >= 0x7f {
			t.Fatalf("non-ASCII byte in %q", out)
		}
	}
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["k"] != "éé \U0001f600 中" || got["d"] != "\x7f" {
		t.Fatalf("round trip: %+v", got)
	}
	if string(ASCIIJSON([]byte(`{"a":1}`))) != `{"a":1}` {
		t.Fatal("ASCII input must be unchanged")
	}
	if string(ASCIIJSON([]byte("\"\xff\""))) != `"\ufffd"` {
		t.Fatalf("invalid UTF-8: %q", ASCIIJSON([]byte("\"\xff\"")))
	}
}

func TestMarshalIsASCIIAndNotHTMLEscaped(t *testing.T) {
	b, err := Marshal(map[string]any{"a": "<tag>&é", "n": json.Number("12345678901234567890")})
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); !strings.Contains(s, "<tag>&\\u00e9") || !strings.Contains(s, "12345678901234567890") || strings.ContainsAny(s, "\n") {
		t.Fatalf("%s", s)
	}
	if _, err := Marshal(make(chan int)); err == nil {
		t.Fatal("unsupported type must fail")
	}
}

func TestJSONBlockKeepsOrderAndStructure(t *testing.T) {
	raw := []byte(`{"z":1,"a":{"m":[1,2,{"é":"\u0000\u001b[31m"}]},"s":"x\ny"}`)
	got := JSONBlock(raw, BodyLimit)
	if !strings.HasPrefix(got, "{\n  \"z\": 1,\n  \"a\": {") {
		t.Fatalf("order or indent: %s", got)
	}
	for i := 0; i < len(got); i++ {
		c := got[i]
		if c != '\n' && (c < 0x20 || c >= 0x7f) {
			t.Fatalf("raw control or non-ASCII byte %#x in block: %q", c, got)
		}
	}
	if !strings.Contains(got, `\u00e9`) {
		t.Fatalf("non-ASCII key not escaped: %s", got)
	}
	long := JSONBlock([]byte(`{"k":"`+strings.Repeat("x", 6000)+`"}`), BodyLimit)
	if len(long) != BodyLimit+len("...[truncated]") || !strings.HasSuffix(long, "...[truncated]") {
		t.Fatalf("not capped: %d", len(long))
	}
	if got := JSONBlock([]byte("not json\x1b"), 50); got != `not json\x1b` {
		t.Fatalf("invalid JSON falls back to sanitized text: %q", got)
	}
}

// json.Indent copies trailing whitespace through.  Only JSON whitespace can follow a valid value, so CR, TAB and extra
// newlines must be gone from the result, and so must anything leading.
func TestJSONBlockDropsWhitespaceAroundTheValue(t *testing.T) {
	const want = "{\n  \"a\": 1\n}"
	for name, raw := range map[string]string{
		"CR CR TAB TAB space (whitespace after the value)": "{\"a\":1}\r\r\t\t ",
		"CRLF":                 "{\"a\":1}\r\n",
		"several newlines":     "{\"a\":1}\n\n\n",
		"a single TAB":         "{\"a\":1}\t",
		"a single space":       "{\"a\":1} ",
		"leading and trailing": "\r\n\t {\"a\":1}\t\r\n ",
		"none at all":          "{\"a\":1}",
	} {
		got := JSONBlock([]byte(raw), BodyLimit)
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
		if strings.ContainsAny(got, "\r\t") || strings.HasSuffix(got, " ") || strings.HasSuffix(got, "\n") {
			t.Errorf("%s: raw CR, TAB or trailing whitespace left in %q", name, got)
		}
	}
	// a body that is only whitespace is not JSON: it takes the escaping path and never reaches the terminal raw
	if got := JSONBlock([]byte("\r\t \n"), BodyLimit); strings.ContainsAny(got, "\r\t\n") {
		t.Errorf("whitespace-only body: %q", got)
	}
	// the fallback for a non-JSON body still escapes every byte, trailing whitespace included
	if got := JSONBlock([]byte("not json\r\t"), BodyLimit); got != `not json\x0d\x09` {
		t.Errorf("non-JSON body: %q", got)
	}
	// the cap still applies after the trim
	if got := JSONBlock([]byte(`{"k":"`+strings.Repeat("x", 6000)+"\"}\r\r\t"), BodyLimit); len(got) > BodyLimit+len(truncMark) || strings.ContainsAny(got, "\r\t") {
		t.Errorf("capped body: len %d", len(got))
	}
}

func TestQuoteIsASCII(t *testing.T) {
	if got := Quote("é\n"); got != `"\u00e9\n"` {
		t.Fatalf("%s", got)
	}
}

// Forged-log-line payloads: nothing raw survives and the line count is unchanged.
func TestForgedLogLinePayloads(t *testing.T) {
	payloads := []string{
		"ok\n2026-11-11 ERROR forged line",
		"ok\r\nHTTP/1.1 200 OK",
		"ok\u2028forged\u2029more",
		"\x1b]0;title\x07\x1b[2J",
		"\x1b[1A\x1b[2Kerased",
	}
	for _, p := range payloads {
		got := Short(p)
		if strings.ContainsAny(got, "\n\r\x1b\a\u2028\u2029") || !utf8.ValidString(got) {
			t.Errorf("payload survived: %q -> %q", p, got)
		}
	}
}
