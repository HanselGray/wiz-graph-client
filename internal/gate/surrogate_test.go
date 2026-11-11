package gate

import (
	"strings"
	"testing"
)

// the fix / the fix: the surrogate check is defence in depth behind the lexer, so several of its branches cannot be reached through
// Check (the lexer refuses a non-hex or truncated escape first).  They are exercised here directly, so the gate keeps 100%
// statement coverage and the branches stay correct if the lexer ever becomes more lenient.
//
// The inputs are built with esc() (see diffforms_test.go) and never written as literal backslash-u sequences: a tool that
// decodes such an escape in the source would turn the valid pairs into plain characters and the table would stop testing them.

func TestSurrogatesPairedTable(t *testing.T) {
	for _, c := range []struct {
		name string
		raw  string
		want bool
	}{
		{"empty", "", true},
		{"plain text", "plain text", true},
		{"valid pair", esc("D83D") + esc("DE00"), true},
		{"valid pair, lower case", esc("d83d") + esc("de00"), true},
		{"plain escapes, boundaries outside the range", esc("0041") + esc("FFFF") + esc("D7FF") + esc("E000"), true},
		{"two pairs, range ends", esc("D800") + esc("DC00") + esc("DBFF") + esc("DFFF"), true},
		{"lone high", esc("D800"), false},
		{"lone high, last of range", esc("DBFF"), false},
		{"lone low", esc("DC00"), false},
		{"lone low, last of range", esc("DFFF"), false},
		{"high then a plain escape", esc("D800") + esc("0041"), false},
		{"high then text", esc("D800") + "x", false},
		{"high then a non-hex escape", esc("D800") + esc("00zz"), false},
		{"high then a non-BMP character", esc("D800") + "\U00010000", false},
		{"high, high, low", esc("D800") + esc("D800") + esc("DC00"), false},
		{"low before high", esc("DE00") + esc("D83D"), false},
		{"pair then lone high", esc("D83D") + esc("DE00") + esc("D800"), false},
		{"non-BMP character then lone high", "\U0001F600" + esc("D800"), false},
		{"escaped backslash, then the text uD800", bs + bs + "uD800", true},
		{"escaped backslash, then a real escape", bs + bs + esc("D800"), false},
		{"not four hex digits is left to the lexer", esc("00zz"), true},
		{"truncated escape", esc("12"), true},
		{"u at the end", bs + "u", true},
		{"backslash at the end", bs, true},
		{"ordinary escapes", bs + "n" + bs + "t" + bs + `"` + bs + "/", true},
		{"braced surrogate", bs + "u{D800}", false},
		{"braced surrogate, last", bs + "u{DFFF}", false},
		{"braced surrogate, lower case", bs + "u{dc00}", false},
		{"braced astral", bs + "u{1F600}", true},
		{"braced plain", bs + "u{0041}", true},
		{"braced non-hex is left to the lexer", bs + "u{zz}", true},
		{"braced empty", bs + "u{}", true},
		{"braced unterminated, empty", bs + "u{", true},
		{"braced unterminated surrogate", bs + "u{D800", false},
	} {
		if got := surrogatesPaired([]rune(c.raw)); got != c.want {
			t.Errorf("%s: surrogatesPaired(%q) = %v, want %v", c.name, c.raw, got, c.want)
		}
	}
}

func TestHexAt(t *testing.T) {
	raw := []rune("0aF9gz")
	for _, c := range []struct {
		i, n int
		v    rune
		ok   bool
	}{
		{0, 4, 0x0aF9, true},
		{0, 1, 0, true},
		{1, 1, 0xa, true},
		{2, 1, 0xF, true},
		{3, 1, 9, true},
		{4, 1, 0, false}, // g
		{5, 1, 0, false}, // z
		{2, 3, 0, false}, // runs into g
		{-1, 1, 0, false},
		{5, 4, 0, false}, // past the end
		{6, 1, 0, false},
	} {
		v, ok := hexAt(raw, c.i, c.n)
		if ok != c.ok || (ok && v != c.v) {
			t.Errorf("hexAt(%d,%d) = %#x,%v want %#x,%v", c.i, c.n, v, ok, c.v, c.ok)
		}
	}
}

// A token span that is not inside the document is refused, not skipped (re-review of abcdef0, Info).
func TestStringEscapesAreSafeRefusesABadSpan(t *testing.T) {
	doc := []rune(`"abc"`)
	for _, c := range []struct {
		start, end int
		want       bool
	}{
		{0, 5, true},
		{1, 4, true},
		{2, 2, true},
		{-1, 3, false},
		{3, 2, false},
		{0, 6, false},
		{6, 7, false},
	} {
		if got := stringEscapesAreSafe(doc, c.start, c.end); got != c.want {
			t.Errorf("stringEscapesAreSafe(%d,%d) = %v, want %v", c.start, c.end, got, c.want)
		}
	}
	bad := []rune(`"` + esc("D800") + `"`)
	if stringEscapesAreSafe(bad, 0, len(bad)) {
		t.Error("an unpaired surrogate inside a good span must be refused")
	}
}

// The the fix forms generator keeps its valid pairs as escapes (they once decayed into plain characters in the source).
func TestFormsPoolKeepsItsEscapes(t *testing.T) {
	joined := strings.Join(escapes, "|")
	for _, want := range []string{esc("D83D") + esc("DE00"), esc("d83d") + esc("de00"), esc("DBFF") + esc("DFFF"), esc("D800"), esc("DC00")} {
		if !strings.Contains(joined, want) {
			t.Errorf("the escape pool lost %q", want)
		}
	}
	for _, e := range escapes {
		for _, r := range e {
			if r > 0x7f {
				t.Errorf("the escape pool holds a non-ASCII character in %q", e)
			}
		}
	}
	for _, pair := range []string{esc("D83D") + esc("DE00"), esc("d83d") + esc("de00"), esc("DBFF") + esc("DFFF"), esc("D800") + esc("DC00")} {
		if !surrogatesPaired([]rune(pair)) {
			t.Errorf("valid pair %q is not treated as paired", pair)
		}
	}
}
