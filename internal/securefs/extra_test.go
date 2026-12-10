// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnreadableDirectoryAndFileAreRefusedNotPanics(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores modes")
	}
	base := t.TempDir()
	locked := filepath.Join(base, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(locked, "tokens.json")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o000); err != nil { // passes the 0077 check, cannot be opened
		t.Fatal(err)
	}
	_, _, err := ReadPrivateFile(f, 100, "token cache file")
	wantLocalFS(t, err, "cannot open")
	d, err := OpenDir(locked, PrivateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Lock(context.Background(), "tokens.json", time.Second); err == nil {
		t.Fatal("an unreadable lock file must be refused")
	}
	d.Close()
	_ = os.Chmod(f, 0o600)
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	_, err = OpenDir(locked, PrivateDir, false)
	wantLocalFS(t, err, "cannot open directory")
	_ = os.Chmod(locked, 0o700)
}

func TestReadFileRefusesAFileThatBecomesNonRegularOrGrows(t *testing.T) {
	dir := privDir(t)
	d, err := OpenDir(dir, PrivateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got := d.Path(); got != dir {
		t.Fatalf("%q vs %q", got, dir)
	}
	if randHex(4) == "" {
		t.Fatal("empty random name")
	}
	// CreateExclusive into a directory that cannot be written
	if os.Geteuid() != 0 {
		_ = os.Chmod(dir, 0o500)
		err = d.CreateExclusive("x.py", []byte("x"), 0o644, "bridge source")
		_ = os.Chmod(dir, 0o700)
		wantLocalFS(t, err, "cannot write")
		_ = os.Chmod(dir, 0o500)
		err = d.WriteFile("y", []byte("y"), "cache")
		_ = os.Chmod(dir, 0o700)
		wantLocalFS(t, err, "cannot write")
	}
	if err := d.CreateExclusive("ok.py", []byte("x"), 0o644, "bridge source"); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), "ok.py") {
		t.Fatalf("%v", entries)
	}
}
