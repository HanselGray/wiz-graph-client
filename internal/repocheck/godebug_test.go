// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// the godebug default tracks the toolchain's minor version, and there is no other godebug setting anywhere.
func TestGodebugValueMatchesTheToolchainAndNothingElseSetsGodebug(t *testing.T) {
	base := string(read(t, "go.mod"))
	if bad := CheckMod([]byte(base)); len(bad) != 0 {
		t.Fatalf("%v", bad)
	}
	for name, mod := range map[string]string{
		"an older default":           strings.ReplaceAll(base, "godebug default=go1.27", "godebug default=go1.25"),
		"a newer default":            strings.ReplaceAll(base, "godebug default=go1.27", "godebug default=go1.28"),
		"a second godebug directive": base + "\ngodebug http2debug=2\n",
		"a second default":           base + "\ngodebug default=go1.27\n",
		"a block with a setting":     base + "\ngodebug (\n\ttlsrsakex=1\n)\n",
		"a toolchain bump alone":     strings.ReplaceAll(base, "toolchain go1.27.5", "toolchain go1.28.0"),
		"no godebug":                 strings.ReplaceAll(base, "godebug default=go1.27", ""),
	} {
		if bad := CheckMod([]byte(mod)); len(bad) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
	// the same bump with a matching default is fine
	ok := strings.ReplaceAll(strings.ReplaceAll(base, "toolchain go1.27.5", "toolchain go1.28.0"), "godebug default=go1.27", "godebug default=go1.28")
	for _, b := range CheckMod([]byte(ok)) {
		if strings.Contains(b, "godebug") {
			t.Errorf("a matching bump was refused: %s", b)
		}
	}
}

func TestNoGoDebugDirectiveInAnySource(t *testing.T) {
	n := 0
	_ = filepath.WalkDir(root(), func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() && (e.Name() == ".git" || e.Name() == "bin") {
			return fs.SkipDir
		}
		if e.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		raw, _ := os.ReadFile(p)
		n++
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//go:debug") {
				rel, _ := filepath.Rel(root(), p)
				t.Errorf("%s:%d: //go:debug directive: the binary's GODEBUG defaults are set by go.mod only", rel, i+1)
			}
		}
		return nil
	})
	if n < 30 {
		t.Fatalf("only %d Go files scanned", n)
	}
}
