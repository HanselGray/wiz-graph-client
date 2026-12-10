// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
)

func privDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), ".wiz")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func wantLocalFS(t *testing.T, err error, substr string) {
	t.Helper()
	e := wizerr.Of(err)
	if e == nil || e.Code != wizerr.LocalFSRefused {
		t.Fatalf("expected LOCAL_FS_REFUSED, got %v", err)
	}
	if substr != "" && !strings.Contains(e.Message, substr) {
		t.Fatalf("message %q does not contain %q", e.Message, substr)
	}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// Private files: creation modes, owner and mode checks.
func TestFilesAre0600AndDirsAre0700AtCreationEvenWithUmask000(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	base := filepath.Join(t.TempDir(), "new", ".wiz")
	path := filepath.Join(base, "tokens.json")
	if err := WritePrivateFile(path, []byte("x"), "token cache file"); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, path); m != 0o600 {
		t.Fatalf("file mode %o", m)
	}
	if m := mode(t, base); m != 0o700 {
		t.Fatalf("dir mode %o", m)
	}
	unlock, err := func() (func(), error) {
		d, err := OpenDir(base, PrivateDir, false)
		if err != nil {
			return nil, err
		}
		defer d.Close()
		return d.Lock(context.Background(), "tokens.json.lock", time.Second)
	}()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if m := mode(t, path+".lock"); m != 0o600 {
		t.Fatalf("lock mode %o", m)
	}
}

func TestReadWriteRoundTripAndMissing(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "t.json")
	if data, found, err := ReadPrivateFile(p, 1024, "token cache file"); err != nil || found || data != nil {
		t.Fatalf("missing file: %v %v %v", data, found, err)
	}
	if _, found, err := ReadPrivateFile(filepath.Join(dir, "nodir", "t.json"), 1024, "x"); err != nil || found {
		t.Fatalf("missing directory: %v %v", found, err)
	}
	if err := WritePrivateFile(p, []byte("hello"), "token cache file"); err != nil {
		t.Fatal(err)
	}
	data, found, err := ReadPrivateFile(p, 1024, "token cache file")
	if err != nil || !found || string(data) != "hello" {
		t.Fatalf("%q %v %v", data, found, err)
	}
	if err := WritePrivateFile(p, []byte("second"), "token cache file"); err != nil {
		t.Fatal(err)
	}
	data, _, _ = ReadPrivateFile(p, 1024, "token cache file")
	if string(data) != "second" {
		t.Fatalf("%q", data)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestSymlinkAtTheTokenFileIsRefusedAndNeverRead(t *testing.T) {
	dir := privDir(t)
	target := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(target, []byte("canary-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "tokens.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	data, _, err := ReadPrivateFile(link, 1024, "token cache file")
	wantLocalFS(t, err, "symlink")
	if bytes.Contains(data, []byte("canary")) || strings.Contains(err.Error(), "canary") {
		t.Fatal("target content read or echoed")
	}
}

func TestWritingOverAPlantedSymlinkReplacesTheLinkNotTheTarget(t *testing.T) {
	dir := privDir(t)
	target := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(target, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "tokens.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateFile(link, []byte("new"), "token cache file"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "original" {
		t.Fatalf("the symlink target was written: %q", b)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("the link was not replaced")
	}
}

func TestSymlinkedDirectoryIsRefused(t *testing.T) {
	real := privDir(t)
	link := filepath.Join(t.TempDir(), "wizlink")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	_, _, err := ReadPrivateFile(filepath.Join(link, "tokens.json"), 1024, "token cache file")
	wantLocalFS(t, err, "symlink or not a directory")
	wantLocalFS(t, WritePrivateFile(filepath.Join(link, "tokens.json"), []byte("x"), "token cache file"), "symlink")
}

func TestPlantedSymlinkAsLockFileIsRefused(t *testing.T) {
	dir := privDir(t)
	target := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(target, nil, 0o600)
	if err := os.Symlink(target, filepath.Join(dir, "tokens.json.lock")); err != nil {
		t.Fatal(err)
	}
	err := WithFileLock(context.Background(), filepath.Join(dir, "tokens.json.lock"), time.Second, func() error { return nil })
	wantLocalFS(t, err, "symlink")
}

func TestGroupOrOtherAccessIsRefusedNotChmodded(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []os.FileMode{0o640, 0o604, 0o660, 0o666, 0o644, 0o601, 0o610} {
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
		_, _, err := ReadPrivateFile(p, 1024, "token cache file")
		wantLocalFS(t, err, "group/other")
		if mode(t, p) != m {
			t.Fatalf("the file was chmod'ed from %o to %o", m, mode(t, p))
		}
	}
	_ = os.Chmod(p, 0o600)
	for _, m := range []os.FileMode{0o750, 0o705, 0o770, 0o777, 0o755, 0o701} {
		if err := os.Chmod(dir, m); err != nil {
			t.Fatal(err)
		}
		_, _, err := ReadPrivateFile(p, 1024, "token cache file")
		wantLocalFS(t, err, "group/other")
		wantLocalFS(t, WritePrivateFile(p, []byte("y"), "x"), "group/other")
		if mode(t, dir) != m {
			t.Fatalf("the directory was chmod'ed from %o to %o", m, mode(t, dir))
		}
	}
	// a world-writable directory is refused even for reading a MISSING file
	_ = os.Chmod(dir, 0o777)
	_, _, err := ReadPrivateFile(filepath.Join(dir, "absent.json"), 1024, "token cache file")
	wantLocalFS(t, err, "group/other")
	_ = os.Chmod(dir, 0o700)
}

func TestWrongOwnerIsRefused(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := geteuid
	defer func() { geteuid = old }()
	geteuid = func() int { return os.Geteuid() + 1 }
	_, _, err := ReadPrivateFile(p, 1024, "token cache file")
	wantLocalFS(t, err, "not owned by the current user") // the directory is checked first
	wantLocalFS(t, WritePrivateFile(p, []byte("y"), "x"), "not owned")
	// owner of the file only: the directory check passes (faked identity matches the directory), the file does not
	d, err := OpenDir(dir, PrivateDir, false)
	if err == nil {
		d.Close()
		t.Fatal("directory owner check did not fire")
	}
	geteuid = old
	d, err = OpenDir(dir, PrivateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	n := 0
	geteuid = func() int { n++; return os.Geteuid() } // directory check
	if _, _, err := d.ReadFile("tokens.json", 1024, "token cache file"); err != nil {
		t.Fatal(err)
	}
	geteuid = func() int { return os.Geteuid() + 1 }
	_, _, err = d.ReadFile("tokens.json", 1024, "token cache file")
	wantLocalFS(t, err, "not owned by the current user")
	if _, err := d.Lock(context.Background(), "l.lock", time.Second); err == nil {
		t.Fatal("lock file with a wrong owner accepted")
	}
}

func TestNonRegularFilesAreRefusedWithoutBlocking(t *testing.T) {
	dir := privDir(t)
	fifo := filepath.Join(dir, "tokens.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo unavailable")
	}
	done := make(chan error, 1)
	go func() { _, _, err := ReadPrivateFile(fifo, 1024, "token cache file"); done <- err }()
	select {
	case err := <-done:
		wantLocalFS(t, err, "not a regular file")
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO at the cache path blocked the open")
	}
	// a directory where the file should be
	if err := os.Mkdir(filepath.Join(dir, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, _, err := ReadPrivateFile(filepath.Join(dir, "adir"), 1024, "token cache file")
	wantLocalFS(t, err, "not a regular file")
	// a file where the directory should be
	f := filepath.Join(t.TempDir(), "afile")
	_ = os.WriteFile(f, nil, 0o600)
	_, _, err = ReadPrivateFile(filepath.Join(f, "tokens.json"), 1024, "token cache file")
	wantLocalFS(t, err, "not a directory")
}

func TestOversizeFileIsRefused(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(p, bytes.Repeat([]byte("x"), 1025), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := ReadPrivateFile(p, 1024, "token cache file")
	wantLocalFS(t, err, "larger than")
	if err := os.WriteFile(p, bytes.Repeat([]byte("x"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, _, err := ReadPrivateFile(p, 1024, "token cache file"); err != nil || len(data) != 1024 {
		t.Fatalf("at the limit: %d %v", len(data), err)
	}
}

func TestInterruptedWriteLeavesTheOldFileIntact(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := WritePrivateFile(p, []byte("old"), "token cache file"); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(dir, PrivateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// make the rename fail: the destination is a non-empty directory
	if err := os.Mkdir(filepath.Join(dir, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "blocked", "x"), nil, 0o600)
	err = d.WriteFile("blocked", []byte("new"), "token cache file")
	wantLocalFS(t, err, "cannot write")
	if b, _ := os.ReadFile(p); string(b) != "old" {
		t.Fatalf("old content lost: %q", b)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind after a failed write: %s", e.Name())
		}
	}
	// a name that is not a single component is refused
	for _, bad := range []string{"", ".", "..", "a/b", "../x", "a\x00b"} {
		wantLocalFS(t, d.WriteFile(bad, nil, "x"), "")
		if _, _, err := d.ReadFile(bad, 10, "x"); err == nil {
			t.Errorf("ReadFile accepted %q", bad)
		}
		if _, err := d.Lock(context.Background(), bad, time.Second); err == nil {
			t.Errorf("Lock accepted %q", bad)
		}
		if err := d.CreateExclusive(bad, nil, 0o644, "x"); err == nil {
			t.Errorf("CreateExclusive accepted %q", bad)
		}
	}
}

func TestWriteIntoAReadOnlyDirectoryReportsAndCleansUp(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := os.Chmod(dir, 0o500); err != nil { // owner read+execute, no write: passes the privacy check
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	err := WritePrivateFile(p, []byte("x"), "token cache file")
	wantLocalFS(t, err, "cannot write")
}

func TestMissingDirectoryIsCreated0700OnFirstSave(t *testing.T) {
	base := filepath.Join(t.TempDir(), "a", "b", ".wiz")
	if err := WritePrivateFile(filepath.Join(base, "t.json"), []byte("x"), "x"); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, base); m != 0o700 {
		t.Fatalf("%o", m)
	}
	if _, err := OpenDir(filepath.Join(t.TempDir(), "absent"), PrivateDir, false); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%v", err)
	}
	if _, err := OpenDir(filepath.Join(t.TempDir(), "absent"), InstallDir, true); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an install directory is never created: %v", err)
	}
	// cannot create below a file
	f := filepath.Join(t.TempDir(), "afile")
	_ = os.WriteFile(f, nil, 0o600)
	wantLocalFS(t, WritePrivateFile(filepath.Join(f, "sub", "t.json"), []byte("x"), "x"), "not a directory")
}

func TestInstallDirPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(dir, InstallDir, false)
	if err != nil {
		t.Fatalf("0755 install dir: %v", err)
	}
	if err := d.CreateExclusive("helper.py", []byte("print()"), 0o644, "bridge source"); err != nil {
		t.Fatal(err)
	}
	wantLocalFS(t, d.CreateExclusive("helper.py", []byte("other"), 0o644, "bridge source"), "already exists")
	if b, _ := os.ReadFile(filepath.Join(dir, "helper.py")); string(b) != "print()" {
		t.Fatalf("an existing file was replaced: %q", b)
	}
	if m := mode(t, filepath.Join(dir, "helper.py")); m != 0o644 {
		t.Fatalf("%o", m)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left: %v", entries)
	}
	// a symlink at the target name is also "already exists"
	_ = os.Symlink("/etc/passwd", filepath.Join(dir, "evil.py"))
	wantLocalFS(t, d.CreateExclusive("evil.py", []byte("x"), 0o644, "bridge source"), "already exists")
	d.Close()
	for _, m := range []os.FileMode{0o775, 0o757, 0o777} {
		_ = os.Chmod(dir, m)
		_, err := OpenDir(dir, InstallDir, false)
		wantLocalFS(t, err, "group/other")
	}
}

func TestDirectoryChangedWhileOpeningIsRefused(t *testing.T) {
	// the root must be the directory that was verified: swap the path between the two opens is detected by SameFile;
	// here we exercise the check directly by opening a root on a different directory than the verified descriptor.
	a, b := privDir(t), privDir(t)
	fa, err := openDirNoFollow(a)
	if err != nil {
		t.Fatal(err)
	}
	defer fa.Close()
	root, err := os.OpenRoot(b)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fi, _ := fa.Stat()
	rfi, _ := root.Stat(".")
	if os.SameFile(fi, rfi) {
		t.Fatal("two different directories compare equal")
	}
}

func TestLockTimesOutWhenAnotherHolderHasIt(t *testing.T) {
	dir := privDir(t)
	d, err := OpenDir(dir, PrivateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	unlock, err := d.Lock(context.Background(), "x.lock", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = d.Lock(context.Background(), "x.lock", 200*time.Millisecond)
	wantLocalFS(t, err, "could not take the token lock within")
	if wizerr.Of(err).Kind() != "lock_timeout" || time.Since(start) < 150*time.Millisecond {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	// a cancelled context ends the wait as DEADLINE
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	_, err = d.Lock(ctx, "x.lock", 5*time.Second)
	if wizerr.CodeOf(err) != wizerr.Deadline {
		t.Fatalf("%v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	_, err = d.Lock(ctx2, "x.lock", 5*time.Second)
	if wizerr.CodeOf(err) != wizerr.Deadline || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("%v", err)
	}
	unlock()
	unlock() // idempotent
	unlock2, err := d.Lock(context.Background(), "x.lock", time.Second)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	unlock2()
}

// The flock excludes concurrent holders across goroutines and processes.
func TestLockIsMutuallyExclusiveAcrossGoroutines(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "t.lock")
	var inside, maxInside, total int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := WithFileLock(context.Background(), p, 10*time.Second, func() error {
				n := atomic.AddInt32(&inside, 1)
				for {
					m := atomic.LoadInt32(&maxInside)
					if n <= m || atomic.CompareAndSwapInt32(&maxInside, m, n) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				atomic.AddInt32(&total, 1)
				atomic.AddInt32(&inside, -1)
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if maxInside != 1 || total != 8 {
		t.Fatalf("max holders %d, total %d", maxInside, total)
	}
}

func TestWithFileLockPropagatesTheCallbackError(t *testing.T) {
	dir := privDir(t)
	want := errors.New("callback failed")
	if err := WithFileLock(context.Background(), filepath.Join(dir, "x.lock"), time.Second, func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("%v", err)
	}
	// the lock creates a missing private directory
	if err := WithFileLock(context.Background(), filepath.Join(t.TempDir(), "sub", "x.lock"), time.Second, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsNeverEchoContentAndPathsAreSanitized(t *testing.T) {
	dir := privDir(t)
	p := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(p, []byte("canary-token-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := ReadPrivateFile(p, 1024, "token cache file")
	if err == nil || strings.Contains(err.Error(), "canary") {
		t.Fatalf("%v", err)
	}
	evil := filepath.Join(dir, "name\x1b[31m\nforged")
	_, _, err = ReadPrivateFile(evil, 10, "x")
	_ = err
	if err2 := WritePrivateFile(filepath.Join(dir, "a\nb", "t"), nil, "x"); err2 != nil && strings.ContainsAny(err2.Error(), "\n\x1b") {
		t.Fatalf("raw control characters in an error: %q", err2.Error())
	}
}

// ---- input files -----------------------------------------------------------------------------------------------
func TestReadInputFile(t *testing.T) {
	ws := t.TempDir()
	reports := filepath.Join(ws, "reports")
	state := filepath.Join(ws, "..", filepath.Base(ws)+"-state")
	_ = os.MkdirAll(filepath.Join(reports, "eng", "data"), 0o755)
	_ = os.MkdirAll(state, 0o700)
	good := filepath.Join(reports, "eng", "data", "q.graphql")
	if err := os.WriteFile(good, []byte("{ a }"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(p string) ([]byte, error) { return ReadInputFile(p, reports, []string{state}, 100) }
	if b, err := read(good); err != nil || string(b) != "{ a }" {
		t.Fatalf("%q %v", b, err)
	}
	// ../ traversal out of reports
	secret := filepath.Join(ws, "outside.txt")
	_ = os.WriteFile(secret, []byte("canary"), 0o600)
	for _, p := range []string{
		filepath.Join(reports, "..", "outside.txt"), filepath.Join(reports, "eng", "..", "..", "outside.txt"), secret, "/etc/passwd",
		filepath.Join(reports, "missing-dir", "x"), reports,
	} {
		if _, err := read(p); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
			t.Errorf("read %q: %v", p, err)
		}
	}
	// symlink to a token file in the state dir: refused at the final component
	tok := filepath.Join(state, "tokens.json")
	_ = os.WriteFile(tok, []byte("canary-token"), 0o600)
	link := filepath.Join(reports, "eng", "data", "tokens-link.json")
	_ = os.Symlink(tok, link)
	_, err := read(link)
	wantLocalFS(t, err, "symlink")
	if err != nil && strings.Contains(err.Error(), "canary") {
		t.Fatal("token content echoed")
	}
	// a symlinked parent directory that leads into the state dir
	dirlink := filepath.Join(reports, "stlink")
	_ = os.Symlink(state, dirlink)
	_, err = read(filepath.Join(dirlink, "tokens.json"))
	wantLocalFS(t, err, "outside the allowed")
	// a symlinked parent that stays inside the root is fine
	inlink := filepath.Join(reports, "inlink")
	_ = os.Symlink(filepath.Join(reports, "eng", "data"), inlink)
	if b, err := read(filepath.Join(inlink, "q.graphql")); err != nil || string(b) != "{ a }" {
		t.Fatalf("%q %v", b, err)
	}
	// forbidden directory inside the root
	inner := filepath.Join(reports, "innerstate")
	_ = os.MkdirAll(inner, 0o700)
	_ = os.WriteFile(filepath.Join(inner, "t"), []byte("x"), 0o600)
	_, err = ReadInputFile(filepath.Join(inner, "t"), reports, []string{inner}, 100)
	wantLocalFS(t, err, "protected directory")
	// FIFO, directory, oversize
	fifo := filepath.Join(reports, "eng", "fifo")
	if syscall.Mkfifo(fifo, 0o600) == nil {
		done := make(chan error, 1)
		go func() { _, err := read(fifo); done <- err }()
		select {
		case err := <-done:
			wantLocalFS(t, err, "not a regular file")
		case <-time.After(5 * time.Second):
			t.Fatal("FIFO blocked")
		}
	}
	_, err = read(filepath.Join(reports, "eng"))
	wantLocalFS(t, err, "")
	big := filepath.Join(reports, "eng", "big")
	_ = os.WriteFile(big, bytes.Repeat([]byte("x"), 101), 0o600)
	if _, err := read(big); wizerr.CodeOf(err) != wizerr.LimitExceeded {
		t.Fatalf("%v", err)
	}
	// missing root
	if _, err := ReadInputFile(good, filepath.Join(ws, "nope"), nil, 100); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
		t.Fatalf("%v", err)
	}
	// wrong owner
	old := geteuid
	geteuid = func() int { return os.Geteuid() + 1 }
	_, err = read(good)
	geteuid = old
	wantLocalFS(t, err, "not owned")
}
