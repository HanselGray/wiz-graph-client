package testutil

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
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
	Item   string
	Label  string
	Doc    string
	Expect string // what the Go gate must decide ("accept" or "refuse")
	Python string // what the the baseline gate decided
	Note   string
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
		gc := GateCase{Item: c.Item, Label: c.Label, Expect: c.Expect, Python: c.Expect, Note: c.Note}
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

// WizQueryDir is the wrapper directory the cross-root tests run against.  It is wrapper_DIR, which
// the Makefile defaults to $(abspath ../wrapper), the sibling directory of this repository; when the variable is not set (a plain `go test`) the same
// sibling is used.  An override MUST be an absolute path.  A relative path or a missing directory FAILS the test: a skipped cross-root test is a
// failed gate.
func WizQueryDir(t testing.TB) string {
	t.Helper()
	dir := os.Getenv("wrapper_DIR")
	if dir == "" {
		dir = filepath.Join(filepath.Dir(RepoRoot()), "wrapper")
	}
	if !filepath.IsAbs(dir) {
		t.Fatalf("wrapper_DIR must be an absolute path, got %q (cross-root tests do not skip)", dir)
	}
	// #nosec G703 -- fp-check: test-only helper (package testutil is not linked into the binary, and an RT5 test asserts that).  The path is the
	// test runner's own wrapper_DIR or the sibling directory of this repository, was just required to be absolute, and is only stat'ed, never
	// opened, written or passed to a shell; a hostile value can only make the test fail.
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("the wrapper directory %s does not exist: set wrapper_DIR to its absolute path (cross-root tests fail, they do not skip)", dir)
	}
	return filepath.Clean(dir)
}

// LogWizQueryEvidence logs what a approval lists for the cross-root tests: the directory, its the control hash and its path-scoped status.
// A failure to compute them is logged, not fatal: the evidence is for the reader, the pass or fail is the test's own.
func LogWizQueryEvidence(t testing.TB, dir string) {
	t.Helper()
	tool := filepath.Join(dir, "tools", "r39-hash.py")
	run := func(args ...string) string {
		// #nosec G204 -- fp-check: test-only helper, never linked into the binary.  The program is the fixed name python3 with -I, the script is
		// <dir>/tools/r39-hash.py of the directory the test is already pointed at, and the other arguments are the literals passed above plus --dir
		// and that same directory; no shell is involved, and the output is only logged as evidence.
		out, err := exec.Command("python3", append([]string{"-I", tool}, append(args, "--dir", dir)...)...).Output()
		if err != nil {
			return "(" + err.Error() + ")"
		}
		return strings.TrimSpace(string(out))
	}
	status := run("status")
	if status == "" {
		status = "clean"
	}
	t.Logf("cross-root tests ran against %s\n  the control hash %s\n  path-scoped status %s", dir, run("hash", "--quiet"), strings.ReplaceAll(status, "\n", "; "))
}
