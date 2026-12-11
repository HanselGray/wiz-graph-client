// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

// layout is a workspace with a private state directory (the protected directory) and a reports directory (the input root).
func layout(t *testing.T) (state, reports string) {
	t.Helper()
	ws := t.TempDir()
	state, reports = filepath.Join(ws, "state"), filepath.Join(ws, "reports")
	for _, d := range []string{state, reports} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return state, reports
}

// A hard link is another name for the same inode.  A link to the token cache inside the input root has a path inside the root, is
// not a symlink, is owned by the user and is mode 0600, so every path-based check passes; the content must still be refused.
func TestAHardLinkToAProtectedFileInsideTheRootIsRefused(t *testing.T) {
	state, reports := layout(t)
	secret := filepath.Join(state, "tokens.json")
	if err := os.WriteFile(secret, []byte(`{"refresh_token":"CANARYREFRESH"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(reports, "v.json")
	if err := os.Link(secret, link); err != nil {
		t.Skip("hard links are not possible here:", err)
	}
	for name, forbidden := range map[string][]string{"with the protected directory listed": {state}, "by the link count alone": nil} {
		b, err := ReadInputFile(link, reports, forbidden, 1<<20)
		if wizerr.CodeOf(err) != wizerr.LocalFSRefused || len(b) != 0 {
			t.Errorf("%s: want LOCAL_FS_REFUSED and no content, got %q %v", name, b, err)
		}
		if err != nil && strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: the error echoes the content", name)
		}
	}
	// the exact-root entry point used by the binary behaves the same
	if _, err := ReadInputFileExactRoot(link, reports, []string{state}, 1<<20); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
		t.Errorf("exact root: %v", err)
	}
}

func TestAnyFileWithASecondNameIsRefusedAndASingleNameIsRead(t *testing.T) {
	_, reports := layout(t)
	one := filepath.Join(reports, "q.graphql")
	if err := os.WriteFile(one, []byte("{ a }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadInputFile(one, reports, nil, 100); err != nil || string(b) != "{ a }" {
		t.Fatalf("a normal file must still be read: %q %v", b, err)
	}
	if err := os.Link(one, filepath.Join(reports, "other-name.graphql")); err != nil {
		t.Skip("hard links are not possible here:", err)
	}
	for _, name := range []string{"q.graphql", "other-name.graphql"} {
		if _, err := ReadInputFile(filepath.Join(reports, name), reports, nil, 100); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The inode check is independent of the paths and of the link count: it also catches an open that lands on a protected file
// itself, which a path-resolution bug could cause.
func TestSameAsProtectedMatchesTheInodeOfAFileInAProtectedDirectory(t *testing.T) {
	state, reports := layout(t)
	secret := filepath.Join(state, "tokens.json")
	other := filepath.Join(reports, "q.graphql")
	for _, p := range []string{secret, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	secretInfo, _ := os.Stat(secret)
	otherInfo, _ := os.Stat(other)
	if !sameAsProtected(secretInfo, []string{state}) {
		t.Error("a protected file was not recognised")
	}
	if sameAsProtected(otherInfo, []string{state}) {
		t.Error("an ordinary file was taken for a protected one")
	}
	if sameAsProtected(secretInfo, []string{filepath.Join(state, "missing"), reports}) {
		t.Error("a protected file matched in a directory that does not hold it")
	}
}
