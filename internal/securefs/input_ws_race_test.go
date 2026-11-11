package securefs

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// the fix (the review re-review part 4): the workspace directory is an ANCESTOR of the input root.  Replacing it with a symlink to another
// workspace used to move the root, because the root's ancestors were resolved on every run.  ReadInputFileExactRoot takes the
// stored, already symlink-free path and refuses any symlink in it.

func wsFixture(t *testing.T) (base, ws, other string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, other = filepath.Join(base, "ws"), filepath.Join(base, "other")
	for _, d := range []string{ws, other} {
		if err := os.MkdirAll(filepath.Join(d, "reports/eng/data"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(ws, "reports/eng/data/q.graphql"), []byte("{ a } INSIDEFILE\n"), 0o600)
	_ = os.WriteFile(filepath.Join(other, "reports/eng/data/q.graphql"), []byte("{ a } OTHERDIRSECRET\n"), 0o600)
	return base, ws, other
}

// Without a race: the workspace has been replaced by a symlink (the reader's perm_ws_swap.sh).
func TestExactRootRefusesAWorkspaceThatIsNowASymlink(t *testing.T) {
	base, ws, other := wsFixture(t)
	file := filepath.Join(ws, "reports/eng/data/q.graphql")
	if b, err := ReadInputFileExactRoot(file, filepath.Join(ws, "reports"), nil, 1000); err != nil || !strings.Contains(string(b), "INSIDE") {
		t.Fatalf("the unswapped workspace must read: %q %v", b, err)
	}
	if err := os.Rename(ws, filepath.Join(base, "ws.real")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, ws); err != nil {
		t.Fatal(err)
	}
	b, err := ReadInputFileExactRoot(file, filepath.Join(ws, "reports"), nil, 1000)
	if err == nil || strings.Contains(string(b), "OTHERDIR") {
		t.Fatalf("a symlinked workspace must be refused, got %q %v", b, err)
	}
	// the plain reader still follows ancestors (a symlinked home or /tmp is normal); only the exact-root reader refuses
	if b, err := ReadInputFile(file, filepath.Join(ws, "reports"), nil, 1000); err != nil || !strings.Contains(string(b), "OTHERDIR") {
		t.Fatalf("ReadInputFile keeps resolving ancestors: %q %v", b, err)
	}
}

// With a race: the reader's race_root2.py ancestor mode.  The workspace directory is swapped for a symlink to a second
// workspace while the reader runs.  No read may return the second workspace's content.
func TestSwappingTheWorkspaceMidReadNeverReadsOutsideIt(t *testing.T) {
	base, ws, other := wsFixture(t)
	wslink := filepath.Join(base, "wslink")
	if err := os.Symlink(other, wslink); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(ws, "reports/eng/data/q.graphql")
	root := filepath.Join(ws, "reports")

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_ = os.Rename(ws, ws+".real")
			_ = os.Rename(wslink, ws)
			_ = os.Rename(ws, wslink)
			_ = os.Rename(ws+".real", ws)
		}
	}()
	inside, refused, escaped := 0, 0, 0
	deadline := time.Now().Add(20 * time.Second)
	for i := 0; i < 4000 && time.Now().Before(deadline); i++ {
		b, err := ReadInputFileExactRoot(file, root, nil, 1000)
		switch {
		case err != nil:
			refused++
			if strings.Contains(err.Error(), "OTHERDIR") {
				escaped++
			}
		case strings.Contains(string(b), "OTHERDIR"):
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
		t.Fatalf("%d reads came from the other workspace (inside %d, refused %d)", escaped, inside, refused)
	}
	if inside == 0 {
		t.Fatalf("no read ever succeeded (refused %d): the test proves nothing", refused)
	}
	t.Logf("inside %d, refused %d, other 0", inside, refused)
}
