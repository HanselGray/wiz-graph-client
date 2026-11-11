package securefs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
)

//(b) as settled by the architect (design commit abcdef0): no symlink leads OUTSIDE the input root.  The root is the
// resolved <workspace>/reports/, the file is opened through os.Root with a root-relative path, and a symlink that stays
// inside the root may be followed.  Two cases pin that reading of the rule.

func TestAnIntermediateDirectorySymlinkLeadingOutsideTheRootIsRefused(t *testing.T) {
	ws := t.TempDir()
	reports := filepath.Join(ws, "reports")
	outside := filepath.Join(ws, "elsewhere") // not a forbidden directory: only the confinement rule can refuse this
	_ = os.MkdirAll(filepath.Join(reports, "eng"), 0o755)
	_ = os.MkdirAll(outside, 0o755)
	if err := os.WriteFile(filepath.Join(outside, "q.graphql"), []byte("{ canary }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(reports, "eng", "out")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(reports, "eng", "out", "q.graphql"),                    // one link out
		filepath.Join(reports, "eng", "out", "..", "elsewhere", "q.graphql"), // a link out, then back by name
	} {
		b, err := ReadInputFile(p, reports, nil, 100)
		if wizerr.CodeOf(err) != wizerr.LocalFSRefused {
			t.Errorf("%s: want LOCAL_FS_REFUSED, got %v", p, err)
		}
		if len(b) != 0 || (err != nil && strings.Contains(err.Error(), "canary")) {
			t.Errorf("%s: content returned or echoed", p)
		}
	}
	// a chain: an in-root link that itself points out
	_ = os.Symlink(filepath.Join(reports, "eng", "out"), filepath.Join(reports, "chain"))
	if _, err := ReadInputFile(filepath.Join(reports, "chain", "q.graphql"), reports, nil, 100); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
		t.Errorf("chained link out: %v", err)
	}
}

func TestAFinalComponentSymlinkResolvingInsideTheRootIsAccepted(t *testing.T) {
	ws := t.TempDir()
	reports := filepath.Join(ws, "reports")
	_ = os.MkdirAll(filepath.Join(reports, "eng", "data"), 0o755)
	target := filepath.Join(reports, "eng", "data", "q.graphql")
	if err := os.WriteFile(target, []byte("{ a }"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(reports, "eng", "latest.graphql")
	if err := os.Symlink(target, link); err != nil { // absolute target, inside the root
		t.Fatal(err)
	}
	rel := filepath.Join(reports, "eng", "latest-rel.graphql")
	if err := os.Symlink(filepath.Join("data", "q.graphql"), rel); err != nil { // relative target, inside the root
		t.Fatal(err)
	}
	for _, p := range []string{link, rel} {
		b, err := ReadInputFile(p, reports, nil, 100)
		if err != nil || string(b) != "{ a }" {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	// the same link shape pointing OUT of the root stays refused
	out := filepath.Join(ws, "outside.graphql")
	_ = os.WriteFile(out, []byte("{ canary }"), 0o600)
	bad := filepath.Join(reports, "eng", "out.graphql")
	_ = os.Symlink(out, bad)
	if b, err := ReadInputFile(bad, reports, nil, 100); wizerr.CodeOf(err) != wizerr.LocalFSRefused || len(b) != 0 {
		t.Errorf("final-component link out: %q %v", b, err)
	}
}
