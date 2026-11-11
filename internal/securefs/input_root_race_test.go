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

// Deterministic: pinRoot against each way the path can disagree with the handle.
func TestPinRootRefusesAnyDisagreementBetweenThePathAndTheHandle(t *testing.T) {
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(ws, "a"), filepath.Join(ws, "b")
	_ = os.Mkdir(a, 0o755)
	_ = os.Mkdir(b, 0o755)

	open := func(path string) *os.Root {
		r, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return r
	}
	// the path and the handle agree
	if err := pinRoot(open(a), a); err != nil {
		t.Fatalf("a real directory must pass: %v", err)
	}
	// the path is now a symlink to another directory (the swap happened before the open)
	link := filepath.Join(ws, "link")
	_ = os.Symlink(b, link)
	if err := pinRoot(open(link), link); err == nil {
		t.Error("a symlink at the root path must be refused")
	}
	// the handle is on A, then the path is replaced by a different real directory (swap, open, swap back)
	h := open(a)
	_ = os.Rename(a, filepath.Join(ws, "a.moved"))
	_ = os.Rename(b, a)
	if err := pinRoot(h, a); err == nil {
		t.Error("a handle on another directory than the one at the path must be refused")
	}
	// a handle on the directory that was moved away, path pointing at a symlink
	_ = os.Remove(a)
	_ = os.Symlink(filepath.Join(ws, "a.moved"), a)
	if err := pinRoot(h, a); err == nil {
		t.Error("a path that became a symlink must be refused")
	}
	// an ancestor that is a symlink
	real := filepath.Join(ws, "real")
	_ = os.MkdirAll(filepath.Join(real, "inner"), 0o755)
	alias := filepath.Join(ws, "alias")
	_ = os.Symlink(real, alias)
	if err := pinRoot(open(filepath.Join(real, "inner")), filepath.Join(alias, "inner")); err == nil {
		t.Error("a symlinked ancestor must be refused")
	}
	// a path that does not exist, a file, and a relative path
	if err := pinRoot(open(filepath.Join(real, "inner")), filepath.Join(ws, "missing")); err == nil {
		t.Error("a missing path must be refused")
	}
	_ = os.WriteFile(filepath.Join(ws, "file"), []byte("x"), 0o600)
	if err := pinRoot(open(filepath.Join(real, "inner")), filepath.Join(ws, "file")); err == nil {
		t.Error("a file at the root path must be refused")
	}
	if err := pinRoot(open(filepath.Join(real, "inner")), "relative/path"); err == nil {
		t.Error("a relative path must be refused")
	}
	// the filesystem root itself
	rootFS, err := os.OpenRoot(string(os.PathSeparator))
	if err == nil {
		defer rootFS.Close()
		if err := pinRoot(rootFS, string(os.PathSeparator)); err != nil {
			t.Errorf("the filesystem root must pass: %v", err)
		}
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
