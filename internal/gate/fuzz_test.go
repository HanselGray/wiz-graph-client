// SPDX-License-Identifier: Apache-2.0

package gate

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// checkInvariants is the property every document must satisfy, accepted or refused.
func checkInvariants(t testing.TB, doc string) (accepted bool) {
	res, err := Check(doc, nil)
	res2, err2 := Check(doc, nil)
	if (err == nil) != (err2 == nil) || (err == nil && res.DocumentSHA256 != res2.DocumentSHA256) {
		t.Fatalf("not deterministic for %q", doc)
	}
	if err != nil {
		e := wizerr.Of(err)
		if e == nil || (e.Code != wizerr.ReadOnlyRefused && e.Code != wizerr.LimitExceeded) {
			t.Fatalf("untyped or unexpected refusal %v for %q", err, doc)
		}
		if len(e.Message) > 400 || strings.ContainsAny(e.Message, "\x00\x1b\n\r\u2028\u2029") {
			t.Fatalf("message not clean: %q", e.Message)
		}
		return false
	}
	// accepted: the structural floor holds independently of the parser
	if len(doc) > 256*1024 || !utf8.ValidString(doc) {
		t.Fatalf("accepted a document that breaks the byte floor: %q", doc)
	}
	for _, r := range doc {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || (r >= 0x7f && r <= 0x9f) {
			t.Fatalf("accepted a control character U+%04X", r)
		}
	}
	// the oracle (the hand-written tokenizer) must not say "a non-query definition" or "not one operation"
	if v := pyCheckDoc(doc, nil); !v.ok && v.unsafe {
		t.Fatalf("UNSAFE: Go accepted %q but the oracle sees a non-query top-level definition (%s)", doc, v.why)
	}
	body, _, berr := BuildRequestBody(doc, nil, nil)
	if berr != nil {
		t.Fatalf("an accepted document cannot be serialized: %v", berr)
	}
	for _, c := range body {
		if c < 0x20 || c >= 0x7f {
			t.Fatalf("body not printable ASCII: %q", body)
		}
	}
	var out struct{ Query string }
	if json.Unmarshal(body, &out) != nil || out.Query != doc {
		t.Fatalf("the sent query differs from the gated query for %q", doc)
	}
	return true
}

// FuzzGate is the fuzz target for the read-only gate.  Seeds: the adversarial table.
func FuzzGate(f *testing.F) {
	for _, c := range testutil.GateCases(f) {
		if len(c.Doc) < 4096 {
			f.Add(c.Doc)
		}
	}
	f.Add("query { a } mutation { b }")
	f.Add("{ a }\u2028mutation { b }")
	f.Fuzz(func(t *testing.T, doc string) { checkInvariants(t, doc) })
}

// TestGeneratedDocumentsKeepTheInvariants is a deterministic, quick version of the fuzz run that always executes: it
// mutates the table's documents with a fixed seed.
func TestGeneratedDocumentsKeepTheInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(20261111))
	var seeds []string
	for _, c := range testutil.GateCases(t) {
		if len(c.Doc) < 2000 {
			seeds = append(seeds, c.Doc)
		}
	}
	atoms := []string{"query", "mutation", "subscription", "fragment", "on", "{", "}", "(", ")", "[", "]", "...", "#", "\n", "\r", "\"", "\"\"\"", "\\", "$", "@", ":", "=", "!", ",", " ", "a", "Q", "\ufeff", "\u2028", "é", "\x00", "1", "-", ".", "&", "|", "type", "extend", "schema"}
	accepted := 0
	for i := 0; i < 30000; i++ {
		b := []byte(seeds[rng.Intn(len(seeds))])
		for k := rng.Intn(4); k >= 0; k-- {
			switch rng.Intn(4) {
			case 0: // insert an atom
				at := rng.Intn(len(b) + 1)
				a := atoms[rng.Intn(len(atoms))]
				b = append(b[:at], append([]byte(a), b[at:]...)...)
			case 1: // delete a range
				if len(b) > 0 {
					at := rng.Intn(len(b))
					end := at + rng.Intn(min(8, len(b)-at)+1)
					b = append(b[:at], b[end:]...)
				}
			case 2: // flip a byte
				if len(b) > 0 {
					b[rng.Intn(len(b))] ^= byte(1 << uint(rng.Intn(8)))
				}
			case 3: // splice another seed
				other := seeds[rng.Intn(len(seeds))]
				at := rng.Intn(len(b) + 1)
				b = append(b[:at], append([]byte(other), b[at:]...)...)
			}
		}
		if checkInvariants(t, string(b)) {
			accepted++
		}
	}
	if accepted == 0 {
		t.Fatal("the generator never produced an accepted document, so it tests nothing")
	}
	t.Logf("30000 generated documents, %d accepted, 0 unsafe", accepted)
}
