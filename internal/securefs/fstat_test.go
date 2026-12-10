// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A failing fstat is a refusal, never a pass (the check is on the open descriptor).
func TestAFailingFstatIsARefusalEverywhere(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := WritePrivateFile(p, []byte("x"), "token cache file"); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "q"), []byte("{ a }"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := fstat
	defer func() { fstat = old }()
	failing := func(*os.File) (fs.FileInfo, error) { return nil, errors.New("fstat failed") }

	fstat = failing
	if _, err := OpenDir(dir, PrivateDir, false); err == nil {
		t.Error("OpenDir passed with a failing fstat")
	}
	fstat = old
	d, err := OpenDir(dir, PrivateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	fstat = failing
	if _, _, err := d.ReadFile("tokens.json", 100, "token cache file"); err == nil {
		t.Error("ReadFile passed with a failing fstat")
	}
	if err := d.WriteFile("new.json", []byte("y"), "token cache file"); err == nil {
		t.Error("WriteFile passed with a failing fstat")
	}
	if _, err := d.Lock(context.Background(), "x.lock", time.Second); err == nil {
		t.Error("Lock passed with a failing fstat")
	}
	if _, err := ReadInputFile(filepath.Join(ws, "q"), ws, nil, 100); err == nil {
		t.Error("ReadInputFile passed with a failing fstat")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file left behind after a failed write: %s", e.Name())
		}
	}
}

func TestCreatingThePrivateDirectoryCanFail(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores modes")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(parent, 0o700)
	_, err := OpenDir(filepath.Join(parent, ".wiz"), PrivateDir, true)
	wantLocalFS(t, err, "cannot create directory")
}
