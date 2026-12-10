// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
)

func TestAFinalComponentSymlinkIntoAProtectedDirectoryInsideTheRootIsRefused(t *testing.T) {
	ws := t.TempDir()
	reports := filepath.Join(ws, "reports")
	protected := filepath.Join(reports, "state")
	_ = os.MkdirAll(protected, 0o700)
	_ = os.WriteFile(filepath.Join(protected, "tokens.json"), []byte("canary"), 0o600)
	link := filepath.Join(reports, "innocent.json")
	if err := os.Symlink(filepath.Join(protected, "tokens.json"), link); err != nil {
		t.Fatal(err)
	}
	b, err := ReadInputFile(link, reports, []string{protected}, 100)
	if wizerr.CodeOf(err) != wizerr.LocalFSRefused || len(b) != 0 || (err != nil && strings.Contains(err.Error(), "canary")) {
		t.Fatalf("%q %v", b, err)
	}
	// a link loop and a dangling link are refused, not followed forever
	_ = os.Symlink(filepath.Join(reports, "b"), filepath.Join(reports, "a"))
	_ = os.Symlink(filepath.Join(reports, "a"), filepath.Join(reports, "b"))
	_ = os.Symlink(filepath.Join(reports, "nowhere"), filepath.Join(reports, "dangling"))
	for _, n := range []string{"a", "dangling"} {
		if _, err := ReadInputFile(filepath.Join(reports, n), reports, nil, 100); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
			t.Errorf("%s: %v", n, err)
		}
	}
}
