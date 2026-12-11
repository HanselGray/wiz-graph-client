// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

func TestReadPublicFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // the umask must not hide a group-writable mode
			t.Fatal(err)
		}
		return p
	}
	ok := write("ca.pem", "PEMDATA", 0o644)
	if b, err := ReadPublicFile(ok, 100, "ca_file"); err != nil || string(b) != "PEMDATA" {
		t.Fatalf("a world-readable file of the user must be read: %q %v", b, err)
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(ok, link); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadPublicFile(link, 100, "ca_file"); err != nil || string(b) != "PEMDATA" {
		t.Fatalf("a symlink to such a file is followed (system bundles are often links): %q %v", b, err)
	}
	for name, path := range map[string]string{
		"group writable": write("gw.pem", "SECRETISH", 0o664),
		"world writable": write("ww.pem", "SECRETISH", 0o666),
		"directory":      dir,
		"missing":        filepath.Join(dir, "missing.pem"),
	} {
		b, err := ReadPublicFile(path, 100, "ca_file")
		if wizerr.CodeOf(err) != wizerr.LocalFSRefused || len(b) != 0 {
			t.Errorf("%s: want LOCAL_FS_REFUSED and no content, got %q %v", name, b, err)
		}
		if err != nil && strings.Contains(err.Error(), "SECRETISH") {
			t.Errorf("%s: the error echoes the content", name)
		}
	}
	if _, err := ReadPublicFile(ok, 3, "ca_file"); wizerr.CodeOf(err) != wizerr.LimitExceeded {
		t.Errorf("over the cap: %v", err)
	}
	// a file of another, non-root user is refused: simulate it by faking the owner
	old := geteuid
	defer func() { geteuid = old }()
	geteuid = func() int { return os.Geteuid() + 1 }
	if os.Geteuid() != 0 {
		if _, err := ReadPublicFile(ok, 100, "ca_file"); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
			t.Errorf("a file owned by someone else: %v", err)
		}
	}
}
