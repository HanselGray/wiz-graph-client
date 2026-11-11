package securefs

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
)

// the fix (the review re-review part 3): the control root used to be resolved early and opened later BY PATH, so renaming <workspace>/reports
// away and putting a symlink to another directory in its place, between the two, made the read come from that other
// directory.  The root is now opened once and pinned; every read goes through the handle.

// The model is the reader's race_root.py: a loop of four renames swaps reports for a symlink to a directory outside it,
// while ReadInputFile runs.  No read may ever return the outside file's content.
func TestSwappingTheRootMidReadNeverReadsOutsideIt(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{"reports/eng/data", "outside/eng/data"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(ws, "reports/eng/data/q.graphql"), []byte("{ a } INSIDEFILE\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "outside/eng/data/q.graphql"), []byte("{ a } OUTSIDEROOTSECRET\n"), 0o600)
	if err := os.Symlink(filepath.Join(ws, "outside"), filepath.Join(ws, "evil")); err != nil {
		t.Fatal(err)
	}
	reports := filepath.Join(ws, "reports")
	file := filepath.Join(reports, "eng", "data", "q.graphql")

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			// Each step may fail while the reader holds the directory busy or the names are mid-swap; ignore that.
			_ = os.Rename(reports, reports+".real")
			_ = os.Rename(filepath.Join(ws, "evil"), reports)
			_ = os.Rename(reports, filepath.Join(ws, "evil"))
			_ = os.Rename(reports+".real", reports)
		}
	}()
	inside, refused, escaped := 0, 0, 0
	deadline := time.Now().Add(20 * time.Second)
	for i := 0; i < 4000 && time.Now().Before(deadline); i++ {
		b, err := ReadInputFile(file, reports, nil, 1000)
		switch {
		case err != nil:
			refused++
			if strings.Contains(err.Error(), "OUTSIDE") {
				escaped++
				t.Logf("error text carries outside content: %v", err)
			}
		case strings.Contains(string(b), "OUTSIDE"):
			escaped++
			if escaped == 1 {
				t.Logf("first escape at iteration %d: %q", i, b)
			}
		default:
			inside++
		}
	}
	stop.Store(true)
	wg.Wait()
	if escaped != 0 {
		t.Fatalf("%d reads came from outside the root (inside %d, refused %d)", escaped, inside, refused)
	}
	if inside == 0 {
		t.Fatalf("no read ever succeeded (refused %d): the test proves nothing", refused)
	}
	t.Logf("inside %d, refused %d, outside 0", inside, refused)
}

// Deterministic: openPinnedRoot against each way the path can contain or become a symlink.
func TestOpenPinnedRootRefusesAnySymlinkInThePath(t *testing.T) {
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(ws, "a"), filepath.Join(ws, "b")
	_ = os.MkdirAll(filepath.Join(a, "inner"), 0o755)
	_ = os.Mkdir(b, 0o755)
	_ = os.WriteFile(filepath.Join(b, "marker"), []byte("x"), 0o600)

	// a real directory path passes and the handle is on that directory
	r, err := openPinnedRoot(filepath.Join(a, "inner"))
	if err != nil {
		t.Fatalf("a real directory must pass: %v", err)
	}
	want, _ := os.Stat(filepath.Join(a, "inner"))
	got, _ := r.Stat(".")
	if !os.SameFile(want, got) {
		t.Error("the handle is not on the named directory")
	}
	r.Close()
	// the final component is a symlink
	link := filepath.Join(ws, "link")
	_ = os.Symlink(b, link)
	if r, err := openPinnedRoot(link); err == nil {
		r.Close()
		t.Error("a symlink as the root must be refused")
	}
	// an ancestor is a symlink (the workspace replaced by a link, the fix)
	if r, err := openPinnedRoot(filepath.Join(link, "marker")); err == nil {
		r.Close()
		t.Error("a symlinked ancestor must be refused")
	}
	alias := filepath.Join(ws, "alias")
	_ = os.Symlink(a, alias)
	if r, err := openPinnedRoot(filepath.Join(alias, "inner")); err == nil {
		r.Close()
		t.Error("a symlinked ancestor must be refused")
	}
	// a path that does not exist, a file, a relative path, an unclean path
	for _, bad := range []string{filepath.Join(ws, "missing"), filepath.Join(b, "marker"), "relative/path", a + "/../b", a + "/", ""} {
		if r, err := openPinnedRoot(bad); err == nil {
			r.Close()
			t.Errorf("%q must be refused", bad)
		}
	}
	// the filesystem root itself
	if r, err := openPinnedRoot(string(os.PathSeparator)); err != nil {
		t.Errorf("the filesystem root must pass: %v", err)
	} else {
		r.Close()
	}
}

// A relative allowedRoot works: it is made absolute before it is pinned.
func TestAReadWithARelativeRootStillWorks(t *testing.T) {
	ws := t.TempDir()
	reports := filepath.Join(ws, "reports")
	_ = os.MkdirAll(reports, 0o755)
	_ = os.WriteFile(filepath.Join(reports, "q"), []byte("{ a }"), 0o600)
	old, _ := os.Getwd()
	if err := os.Chdir(ws); err != nil {
		t.Skip("cannot chdir")
	}
	defer func() { _ = os.Chdir(old) }()
	b, err := ReadInputFile("reports/q", "reports", nil, 100)
	if err != nil || string(b) != "{ a }" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := ReadInputFile("reports/q", "nothere", nil, 100); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
		t.Fatalf("%v", err)
	}
}
