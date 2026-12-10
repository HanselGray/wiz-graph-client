// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// RepoRoot is the repository root, found from this file's own location.
func RepoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// ReadTestdata reads a file under testdata/.
func ReadTestdata(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(RepoRoot(), "testdata", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GateCase is one row of the exported adversarial table (testdata/gate/cases.json).
type GateCase struct {
	Item     string
	Label    string
	Doc      string
	Expect   string // what the gate must decide ("accept" or "refuse")
	Baseline string // the table's own verdict, before a go_expect override
	Note     string
}

type gateCaseJSON struct {
	Item     string  `json:"item"`
	Label    string  `json:"label"`
	Expect   string  `json:"expect"`
	GoExpect string  `json:"go_expect"`
	Note     string  `json:"note"`
	Doc      *string `json:"doc"`
	DocHex   string  `json:"doc_hex"`
	Parts    [][]any `json:"parts"`
}

// GateCases loads the exported table.
func GateCases(t testing.TB) []GateCase {
	t.Helper()
	var f struct {
		Cases []gateCaseJSON `json:"cases"`
	}
	if err := json.Unmarshal(ReadTestdata(t, "gate/cases.json"), &f); err != nil {
		t.Fatal(err)
	}
	var out []GateCase
	for _, c := range f.Cases {
		gc := GateCase{Item: c.Item, Label: c.Label, Expect: c.Expect, Baseline: c.Expect, Note: c.Note}
		if c.GoExpect != "" {
			gc.Expect = c.GoExpect
		}
		switch {
		case c.Doc != nil:
			gc.Doc = *c.Doc
		case c.DocHex != "":
			b, err := hex.DecodeString(c.DocHex)
			if err != nil {
				t.Fatal(err)
			}
			gc.Doc = string(b)
		default:
			var sb strings.Builder
			for _, p := range c.Parts {
				sb.WriteString(strings.Repeat(p[0].(string), int(p[1].(float64))))
			}
			gc.Doc = sb.String()
		}
		out = append(out, gc)
	}
	return out
}
