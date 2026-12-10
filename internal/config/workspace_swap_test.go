// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

// wiz-graph-client init stores a symlink-free workspace path.  LoadWorkspace used to re-resolve it on every run,
// so `mv ws ws.real && ln -s other ws` silently moved the input root to other/reports.  It now refuses.
func TestLoadWorkspaceRefusesAStoredPathThatIsNowASymlink(t *testing.T) {
	testutil.NewHome(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, other := filepath.Join(base, "ws"), filepath.Join(base, "other")
	for _, d := range []string{ws, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SaveWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadWorkspace(); err != nil || got != ws {
		t.Fatalf("%q %v", got, err)
	}
	// mv ws ws.real && ln -s other ws
	if err := os.Rename(ws, ws+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, ws); err != nil {
		t.Fatal(err)
	}
	got, err := LoadWorkspace()
	if wizerr.CodeOf(err) != wizerr.ConfigInvalid || got != "" || !strings.Contains(err.Error(), "wiz-graph-client init --workspace") {
		t.Fatalf("a swapped workspace must be refused: %q %v", got, err)
	}
	// an ancestor that became a symlink is refused the same way
	if err := os.Remove(ws); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(ws+".real", ws); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(base, base+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base+".moved", base); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWorkspace(); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatalf("a symlinked ancestor must be refused: %v", err)
	}
	_ = os.Remove(base)
	_ = os.Rename(base+".moved", base)
	// a stored path that is not already clean is not what wiz-graph-client init wrote
	cfg, _ := WorkspaceConfigPath()
	for _, stored := range []string{ws + "/../ws", ws + "/", ws + "/."} {
		if err := os.WriteFile(cfg, []byte(`{"version":1,"workspace_root":"`+stored+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWorkspace(); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
			t.Errorf("accepted stored path %q", stored)
		}
	}
}
