package gate

import (
	"math/rand"
	"strings"
)

// Generator for the the fix forms (the control differential).  Used by TestDumpDifferentialCorpus when WIZ_DIFF_FORMS is set.

var (
	formWS    = []string{" ", "\n", " # c\n", ",", "\t", "\r\n", " , ", "#x\n", "\n\n"}
	formNames = []string{"F", "G", "a", "fragment", "on", "query", "_x1", "__typename", "true", "null", "Q"}
	formVars  = []string{"$x: Int", "", "$x: Int = 1", "$x: [Int!]! @d", "$x", "$a: A, $b: B", "$x: Int = $y"}
	// escape pool: boundaries of the surrogate ranges, valid and invalid forms
	escapes = []string{
		`퟿`, `\uD800`, `\uDBFF`, `\uDC00`, `\uDFFF`, ``, `A`, `\ud83d`, `\ude00`, `\uD83D`, `\uDE00`, `￿`,
		`\u0000`, `\u00zz`, `\uD8`, `\u`, `𐀀`, `😀`, `\uDE00\uD83D`, `\uD800\uD800`, `􏿿`,
		`\u{D800}`, `\u{1F600}`, `\u{0041}`, `\u{DFFF}`, `\u{110000}`, `\u{}`, `\u{`, `\\uD800`, `\\`, `\"`, `\n`, `\/`, `\x`,
	}
	formText = []string{"", "a", " ", "é", "😀", " ", "\\"}
)

func formString(r *rand.Rand) string {
	var b strings.Builder
	n := r.Intn(4)
	for i := 0; i < n; i++ {
		if r.Intn(3) == 0 {
			b.WriteString(pick(r, formText))
		} else {
			b.WriteString(pick(r, escapes))
		}
	}
	body := b.String()
	if r.Intn(8) == 0 {
		return `"""` + body + `"""`
	}
	return `"` + body + `"`
}

func formValue(r *rand.Rand) string {
	s := formString(r)
	switch r.Intn(6) {
	case 0:
		return "[" + s + ", " + formString(r) + "]"
	case 1:
		return "{k: " + s + "}"
	default:
		return s
	}
}

func genForm(r *rand.Rand) string {
	ws := func() string { return pick(r, formWS) }
	opt := func() string { // optional whitespace
		if r.Intn(2) == 0 {
			return ""
		}
		return ws()
	}
	switch r.Intn(10) {
	case 0, 1, 2, 3: // fragment definitions with a parenthesis at different places
		name := pick(r, formNames)
		def := "fragment" + ws() + name
		switch r.Intn(5) {
		case 0, 1:
			def += opt() + "(" + pick(r, formVars) + ")" + ws() + "on" + ws() + "T" + opt() + "{ a }"
		case 2:
			def += ws() + "on" + ws() + "T" + opt() + "(" + pick(r, formVars) + ")" + opt() + "{ a }"
		case 3:
			def += ws() + "on" + ws() + "T" + opt() + "{ a(" + pick(r, formNames) + ": 1) }"
		default:
			def += ws() + "on" + ws() + "T" + opt() + "{ a }"
		}
		if r.Intn(2) == 0 {
			return "{ ..." + name + " }" + ws() + def
		}
		return def + ws() + "{ ..." + name + " }"
	case 4: // operations with variable definitions, and fields called fragment
		switch r.Intn(3) {
		case 0:
			return "query" + ws() + pick(r, formNames) + opt() + "(" + pick(r, formVars) + ")" + opt() + "{ a(x: $x) }"
		case 1:
			return "{ fragment(a: 1) { b } fragment " + pick(r, formNames) + "(x: 1) }"
		default:
			return "{ a @fragment " + pick(r, formNames) + "(x: 1) }"
		}
	default: // strings with escapes in the places a string may appear
		v := formValue(r)
		switch r.Intn(5) {
		case 0:
			return "{ a(x: " + v + ") }"
		case 1:
			return "query ($v: String = " + v + ") { a(x: $v) }"
		case 2:
			return "{ a @d(x: " + v + ") { b(y: " + formValue(r) + ") } }"
		case 3:
			return "query Q($v: [String] = [" + formString(r) + "]) { a(x: " + v + ", y: $v) }"
		default:
			return "{ a(x: " + v + formWS[r.Intn(len(formWS))] + "z: " + formString(r) + ") }"
		}
	}
}
