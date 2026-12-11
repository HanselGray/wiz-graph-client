// SPDX-License-Identifier: Apache-2.0

package sanitize

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

// Invisible code points: unicode.IsPrint accepts the default-ignorable letters and marks, so they must be escaped explicitly.
func TestStringEscapesInvisibleCodePoints(t *testing.T) {
	probes := []rune{0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x3164, 0xFFA0, 0xFE00, 0xFE0F, 0xE0100, 0xE01EF, 0x2800,
		0x200B, 0x200E, 0x202E, 0x2060, 0x2066, 0xFEFF, 0x00AD, 0x061C, 0xE0001, 0xE0041}
	for _, r := range probes {
		if got := String("a"+string(r)+"b", 10); strings.ContainsRune(got, r) {
			t.Errorf("U+%04X is left raw: %q", r, got)
		}
	}
	n := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			n++
			if got := String(string(r), 2); strings.ContainsRune(got, r) {
				t.Fatalf("U+%04X is left raw", r)
			}
		}
	}
	if n < 250 {
		t.Fatalf("only %d code points were swept; the tables changed", n)
	}
	// visible text and ordinary non-ASCII letters stay readable
	if got := String("naïve café 中文 😀", 20); got != "naïve café 中文 😀" {
		t.Fatalf("%q", got)
	}
}

func TestCellGuardsTheFirstCharacterAndTheBackslash(t *testing.T) {
	for in, want := range map[string]string{
		`=HYPERLINK("x")`: `\x3dHYPERLINK("x")`,
		"+cmd":            `\x2bcmd`,
		"-2+3":            `\x2d2+3`,
		"@SUM(1)":         `\x40SUM(1)`,
		`"open quote`:     `\x22open quote`,
		"\ttab first":     `\x09tab first`,
		"a=b":             "a=b",
		`x" y`:            `x" y`,
		"":                "",
		"plain":           "plain",
		"a\tb":            `a\x09b`,
		`a\x09b`:          `a\x5cx09b`,      // a literal backslash-x09 no longer prints like a real tab
		"\xcd\x8f=x":      "\\" + "u034f=x", // U+034F, an invisible letter, first
	} {
		if got := Cell(in, 100); got != want {
			t.Errorf("Cell(%q) = %q, want %q", in, got, want)
		}
	}
	// the notation is reversible: the two inputs that used to print alike now differ
	if Cell("a\tb", 100) == Cell(`a\x09b`, 100) {
		t.Error("a tab and the text \\x09 print alike")
	}
	if got := Cell(strings.Repeat("é", 10), 4); got != "éééé...[truncated]" {
		t.Errorf("limit: %q", got)
	}
}

// A cell that begins with a double quote opens a quoted field in a csv reader with tab as its delimiter and swallows the records
// after it.  Every cell of a hostile table must read back as the same number of rows and fields.
func TestHostileCellsReadBackOneRowPerRecord(t *testing.T) {
	hostile := []string{`"evil`, `=1+1`, "+cmd", "-1", "@x", `x" y`, `a\x09b`, "a\tb", "line\nbreak", `""`, `"`, "\xe2\xa0\x80", "\xe3\x85\xa4x"}
	var b strings.Builder
	b.WriteString("id\tname\tslug\n")
	for i, h := range hostile {
		b.WriteString(strings.Join([]string{Cell(string(rune('a'+i)), 10), Cell(h, 100), Cell("s", 10)}, "\t") + "\n")
	}
	r := csv.NewReader(strings.NewReader(b.String()))
	r.Comma = '\t'
	r.LazyQuotes = true // a quote inside an unquoted field is text, as in python csv and pandas
	rows, err := r.ReadAll()
	if err != nil || len(rows) != len(hostile)+1 {
		t.Fatalf("%d rows for %d records: %v", len(rows), len(hostile), err)
	}
	for i, row := range rows[1:] {
		if len(row) != 3 || row[2] != "s" {
			t.Errorf("record %d read back as %q", i, row)
		}
		if c := row[1]; c != "" && strings.IndexByte("=+-@\"\t\r", c[0]) >= 0 {
			t.Errorf("record %d starts with %q: a spreadsheet would evaluate it", i, c[:1])
		}
	}
}

func TestRedactRemovesRegisteredSecretsAndJWTShapes(t *testing.T) {
	const refresh, clientID = "REFRESHSECRET0123456789", "client-id-0123456789"
	RegisterSecret(refresh)
	RegisterSecret(clientID)
	RegisterSecret("short") // below the minimum: ignored, or every "short" in an error text would vanish
	const jwt = "eyJhbGciOiJub25lIn0.eyJleHAiOjF9.CANARYSIG"
	for in, want := range map[string]string{
		`Variable "$refresh_token" got invalid value "` + refresh + `"; Int cannot represent`: `Variable "$refresh_token" got invalid value "[redacted]"; Int cannot represent`,
		"headers: Authorization: Bearer " + jwt + " end":                                      "headers: Authorization: Bearer [redacted] end",
		"twice " + refresh + " and " + clientID:                                               "twice [redacted] and [redacted]",
		"a token this process never saw: eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.AAAAAAAAAAAA":   "a token this process never saw: [redacted]",
		"a short word stays":                           "a short word stays",
		"nothing to see; eyJ alone and a.b.c are text": "nothing to see; eyJ alone and a.b.c are text",
		"": "",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestASCIIJSONLenMatchesASCIIJSON(t *testing.T) {
	for _, in := range []string{"", "plain", `{"k":"v"}`, "caf\xc3\xa9", "\xe4\xb8\xad\xe6\x96\x87", "\xf0\x9f\x98\x80", "bad\xffbyte", "\x7f", "\xef\xbb\xbfbom", "\xed\xa0\x80", "trunc\xe4\xb8",
		strings.Repeat("\xc3\xa9", 1000)} {
		if got, want := ASCIIJSONLen([]byte(in)), len(ASCIIJSON([]byte(in))); got != want {
			t.Errorf("%q: ASCIIJSONLen=%d, len(ASCIIJSON)=%d", in, got, want)
		}
	}
}

// ---- render shortcut ---------------------------------------------------------------------------------------------------------

// The shortcut for printable ASCII must return exactly what the loop returns, for String and for Cell, at and around the limit.
func TestRenderShortcutEqualsTheLoop(t *testing.T) {
	var all strings.Builder
	for c := 0; c < 256; c++ {
		all.WriteByte(byte(c))
	}
	inputs := []string{"", "a", "plain text", `back\slash`, "=SUM(A1)", "+1", "-1", "@x", `"q"`, "tab\there", "del\x7f", "tilde~", "space ", all.String(), "caf\u00e9"}
	for _, s := range inputs {
		for _, limit := range []int{-1, 0, 1, len(s) - 1, len(s), len(s) + 1, 200} {
			for _, esc := range []bool{false, true} {
				if got, want := render(s, limit, esc), renderSlow(s, limit, esc); got != want {
					t.Errorf("render(%q, %d, %v) = %q, loop gives %q", s, limit, esc, got, want)
				}
			}
		}
	}
}

func FuzzRenderShortcut(f *testing.F) {
	for _, s := range []string{"", "plain", `a\b`, "=1", "x\x1b[0m", "caf\u00e9", "\xff\xfe", "\u2028"} {
		f.Add(s, 5)
	}
	f.Fuzz(func(t *testing.T, s string, limit int) {
		if limit > 1<<12 {
			limit %= 1 << 12
		}
		for _, esc := range []bool{false, true} {
			if got, want := render(s, limit, esc), renderSlow(s, limit, esc); got != want {
				t.Fatalf("render(%q, %d, %v) = %q, loop gives %q", s, limit, esc, got, want)
			}
		}
	})
}

// ---- AppendJSON --------------------------------------------------------------------------------------------------------------

// reference is what the program did before AppendJSON: json.Compact or json.Indent, then ASCIIJSON.
func reference(t testing.TB, src []byte, indent bool) []byte {
	t.Helper()
	var b bytes.Buffer
	var err error
	if indent {
		err = json.Indent(&b, src, "", "  ")
	} else {
		err = json.Compact(&b, src)
	}
	if err != nil {
		t.Fatalf("reference: %v", err)
	}
	return ASCIIJSON(b.Bytes())
}

var appendJSONCases = []string{
	`null`, `true`, `0`, `-1.5e+10`, `"x"`, `""`, `[]`, `{}`, `[ ]`, `{ }`, `[[]]`, `[{}]`, `{"a":[]}`, `{"a":{}}`,
	`{"a":1,"b":[1,2,{"c":null}],"d":"e"}`,
	" {\n\t\"a\" :\r 1 ,\n \"b\":[ 1 , 2 ]\n}\n",
	`{"k":"caf\u00e9 \u00e9 caf\u00e9 n\u1ea1i \ud83d\ude00"}`,
	"{\"k\":\"caf\u00e9 n\u1ea1i \U0001F600 \u2028 \u007f \\\" \\\\ \\/ \\n\"}",
	"{\"caf\u00e9\":[\"\u00e9\"]}",
	`["\\"]`, `["\\\\"]`, `["\\u00e9"]`, `"\""`,
	`{"a":{"b":{"c":{"d":[[[[1]]]]}}}}`,
	`[1,[2,[3,[4,[]]]],{"x":{}}]`,
}

func TestAppendJSONMatchesCompactAndIndentThenASCIIJSON(t *testing.T) {
	for _, c := range appendJSONCases {
		for _, indent := range []bool{false, true} {
			got, err := AppendJSON(nil, []byte(c), indent, 0)
			if err != nil {
				t.Errorf("%q indent=%v: %v", c, indent, err)
				continue
			}
			if want := reference(t, bytes.TrimSpace([]byte(c)), indent); !bytes.Equal(got, want) {
				t.Errorf("%q indent=%v:\n got %q\nwant %q", c, indent, got, want)
			}
		}
	}
}

func TestAppendJSONAppendsAndLeavesDstAloneOnRefusal(t *testing.T) {
	got, err := AppendJSON([]byte("pre:"), []byte(`{"a":[1]}`), false, 0)
	if err != nil || string(got) != `pre:{"a":[1]}` {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"\"a\x1bb\"", "\x1b", "{\"a\":\x00}", "\"a\nb\"", "\"a\tb\"", "caf\u00e9", `{"a":"x`, `"x\`, `"x\` + "\x01" + `"`, `[1,2`, `]`, `{"a":1}}`, "\"\\\x1b\""} {
		dst := []byte("keep")
		got, err := AppendJSON(dst, []byte(bad), false, 0)
		if err != ErrJSONText || string(got) != "keep" {
			t.Errorf("%q: %q %v", bad, got, err)
		}
	}
}

// The bound stops an output that indenting would make huge: ten thousand nested arrays and a few thousand elements are 30 KB of input and
// gigabytes of indentation.  Compact output is never longer than the input's escaped size, so the bound only meets indented output.
func TestAppendJSONStopsAtTheBoundInsteadOfGrowing(t *testing.T) {
	const depth = 9000
	src := []byte(strings.Repeat("[", depth) + strings.Repeat("0,", 5000) + "0" + strings.Repeat("]", depth))
	const bound = 1 << 20
	dst := []byte("keep")
	got, err := AppendJSON(dst, src, true, bound)
	if err != ErrJSONTooLarge || string(got) != "keep" {
		t.Fatalf("indented: %d bytes, %v", len(got), err)
	}
	if cap(got) > 4*bound { // it stopped near the bound; it did not build the whole output first
		t.Errorf("capacity %d for a bound of %d", cap(got), bound)
	}
	compact, err := AppendJSON(nil, src, false, bound)
	if err != nil || len(compact) != len(src) {
		t.Fatalf("compact: %d bytes, %v", len(compact), err)
	}
	// the bound is on what is appended, not on dst, and an output exactly at it is kept
	out := []byte(`{"a":[1]}`)
	if got, err := AppendJSON(make([]byte, 100), out, false, len(out)); err != nil || len(got) != 100+len(out) {
		t.Errorf("exactly at the bound: %d %v", len(got), err)
	}
	if _, err := AppendJSON(nil, out, false, len(out)-1); err != ErrJSONTooLarge {
		t.Errorf("one over: %v", err)
	}
}

// Whatever the input, a success holds only printable ASCII and JSON white space, so nothing raw reaches a terminal.
func FuzzAppendJSON(f *testing.F) {
	for _, c := range appendJSONCases {
		f.Add([]byte(c), true)
		f.Add([]byte(c), false)
	}
	f.Add([]byte("\"\xff\xfe\x80\""), false)
	f.Add([]byte("[\"\x1b\"]"), true)
	f.Fuzz(func(t *testing.T, src []byte, indent bool) {
		got, err := AppendJSON(nil, src, indent, 0)
		if err != nil {
			if len(got) != 0 {
				t.Fatalf("refusal left %q", got)
			}
			return
		}
		for _, c := range got {
			if c >= 0x7f || (c < 0x20 && c != '\n') {
				t.Fatalf("raw byte %#x in %q (from %q)", c, got, src)
			}
		}
		if json.Valid(src) {
			if want := reference(t, bytes.TrimSpace(src), indent); !bytes.Equal(got, want) {
				t.Fatalf("indent=%v src %q:\n got %q\nwant %q", indent, src, got, want)
			}
		}
	})
}
