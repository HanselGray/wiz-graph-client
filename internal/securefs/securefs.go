// SPDX-License-Identifier: Apache-2.0

// Package securefs implements the private file handling for token caches, lock files, rate-limit state and
// the workspace config.  POSIX only (Linux and macOS).
//
// Rules implemented here:
//   - A directory is opened with O_NOFOLLOW|O_DIRECTORY and checked with fstat on the open descriptor: owned by the
//     effective uid and, for a private directory, no group or other access.  It is created 0700 when missing.  A
//     directory that fails the check is REFUSED, never chmod'ed.
//   - Every file is then opened through an os.Root on that directory, so a directory swapped for a symlink after the
//     check cannot redirect the open: the root is compared with the verified descriptor (os.SameFile).
//   - Files are opened with O_NOFOLLOW and checked with fstat on the open file: regular file, owned by the effective
//     uid, mode&0077 == 0 (private) and a size cap.  A FIFO planted at the name is refused, not blocked on
//     (O_NONBLOCK on open).
//   - Files are created with mode 0600 at creation, never chmod'ed afterwards.  A write goes to a temp file in the
//     same directory (O_EXCL) and an atomic rename swaps it in, so an interrupted write leaves the old file intact.
//   - The lock is an flock on a sidecar file, taken with a bounded wait.
//
// Imports: standard library and our own error package only.
package securefs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/sanitize"
)

// DirPolicy selects the directory check.
type DirPolicy int

const (
	// PrivateDir: owned by the effective uid, no group or other access (token cache directories).
	PrivateDir DirPolicy = iota
	// InstallDir: owned by the effective uid, not group or other writable (where the bridge source is installed).
	InstallDir
)

const (
	pollInterval = 50 * time.Millisecond
	oNofollow    = syscall.O_NOFOLLOW
	oCloexec     = syscall.O_CLOEXEC
	oDirectory   = syscall.O_DIRECTORY
	oNonblock    = syscall.O_NONBLOCK
)

// fstat is the descriptor check (fstat on the OPEN file).  It is a variable only so that tests in this package can prove that
// a failing fstat is a refusal, never a pass.
var fstat = func(f *os.File) (fs.FileInfo, error) { return f.Stat() }

// geteuid is the only identity source, so tests in this package can fake a different owner.
var geteuid = os.Geteuid

func refuse(msg string) *wizerr.Error { return wizerr.New(wizerr.LocalFSRefused, msg) }

func p(path string) string { return sanitize.String(path, 120) }

// Dir is a verified directory.  Close it when done.
type Dir struct {
	path string
	f    *os.File
	root *os.Root
}

func openDirNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- fp-check: the path is the private directory this function exists to verify.  It is opened with
	// O_NOFOLLOW|O_DIRECTORY and then checked with fstat (owner, mode) by the caller before any file is opened through
	// an os.Root on it; refusing is the failure mode.  There is no fixed root to scope it to: the directory IS the root.
	return os.OpenFile(path, os.O_RDONLY|oNofollow|oDirectory|oCloexec, 0)
}

func checkOwnerMode(fi fs.FileInfo, what, path string, mask fs.FileMode, wantDir bool) error {
	if !wantDir && !fi.Mode().IsRegular() {
		return refuse(what + " is not a regular file: " + p(path))
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return refuse(what + " ownership cannot be checked on this platform: " + p(path))
	}
	if int(st.Uid) != geteuid() {
		return refuse(what + " is not owned by the current user: " + p(path))
	}
	if fi.Mode().Perm()&mask != 0 {
		fix := "chmod 600 "
		if wantDir {
			fix = "chmod 700 "
		}
		return refuse(what + " is accessible by group/other (mode " + strconv.FormatUint(uint64(fi.Mode().Perm()), 8) +
			"); refusing to use it. Fix with: " + fix + p(path))
	}
	return nil
}

// OpenDir opens and verifies the directory at path.  With create and PrivateDir a missing directory is created 0700.
// A missing directory without create returns an error that satisfies errors.Is(err, fs.ErrNotExist).
func OpenDir(path string, policy DirPolicy, create bool) (*Dir, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, refuse("cannot resolve directory " + p(path))
	}
	f, err := openDirNoFollow(abs)
	if errors.Is(err, fs.ErrNotExist) {
		if !create || policy != PrivateDir {
			return nil, err
		}
		if merr := os.MkdirAll(abs, 0o700); merr != nil {
			return nil, refuse("cannot create directory " + p(abs) + ": " + sanitize.Short(errText(merr)))
		}
		f, err = openDirNoFollow(abs)
	}
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, refuse("directory is a symlink or not a directory: " + p(abs))
		}
		return nil, refuse("cannot open directory " + p(abs) + ": " + sanitize.Short(errText(err)))
	}
	fi, err := fstat(f)
	if err != nil {
		_ = f.Close()
		return nil, refuse("cannot stat directory " + p(abs))
	}
	mask := fs.FileMode(0o077)
	if policy == InstallDir {
		mask = 0o022
	}
	if cerr := checkOwnerMode(fi, "directory", abs, mask, true); cerr != nil {
		_ = f.Close()
		return nil, cerr
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		_ = f.Close()
		return nil, refuse("cannot open directory " + p(abs) + ": " + sanitize.Short(errText(err)))
	}
	rfi, err := root.Stat(".")
	if err != nil || !os.SameFile(fi, rfi) {
		_ = root.Close()
		_ = f.Close()
		return nil, refuse("directory changed while it was being opened: " + p(abs))
	}
	return &Dir{path: abs, f: f, root: root}, nil
}

func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// Close releases the descriptors.
func (d *Dir) Close() {
	_ = d.root.Close()
	_ = d.f.Close()
}

// Path is the absolute, cleaned directory path.
func (d *Dir) Path() string { return d.path }

func validName(name string) error {
	if name == "" || name == "." || name == ".." {
		return refuse("file name is not allowed: " + p(name))
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' || name[i] == 0 {
			return refuse("file name must be a single path component: " + p(name))
		}
	}
	return nil
}

func (d *Dir) openFile(name string, flag int, perm fs.FileMode, what string) (*os.File, error) {
	f, err := d.root.OpenFile(name, flag|oNofollow|oCloexec, perm)
	if err != nil {
		// A symlink at the final component is refused whether it points inside the directory (O_NOFOLLOW gives ELOOP)
		// or outside it (os.Root refuses to leave the directory).
		if fi, lerr := d.root.Lstat(name); errors.Is(err, syscall.ELOOP) || (lerr == nil && fi.Mode()&fs.ModeSymlink != 0) {
			return nil, refuse(what + " is a symlink; refusing: " + p(name))
		}
		return nil, err
	}
	return f, nil
}

// ReadFile returns the file's bytes.  found is false (and err nil) when it does not exist.  It refuses symlinks, a
// wrong owner, group/other access, a non-regular file and anything larger than maxBytes.
func (d *Dir) ReadFile(name string, maxBytes int64, what string) (data []byte, found bool, err error) {
	if err = validName(name); err != nil {
		return nil, false, err
	}
	// O_NONBLOCK: a FIFO planted at this name must be refused by the fstat check, not block the open.
	f, err := d.openFile(name, os.O_RDONLY|oNonblock, 0, what)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		var we *wizerr.Error
		if errors.As(err, &we) {
			return nil, false, err
		}
		return nil, false, refuse("cannot open " + what + " " + p(name) + ": " + sanitize.Short(errText(err)))
	}
	defer f.Close()
	fi, err := fstat(f)
	if err != nil {
		return nil, false, refuse("cannot stat " + what + " " + p(name))
	}
	if cerr := checkOwnerMode(fi, what, name, 0o077, false); cerr != nil {
		return nil, false, cerr
	}
	if fi.Size() > maxBytes {
		return nil, false, refuse(what + " is larger than " + strconv.FormatInt(maxBytes, 10) + " bytes; refusing")
	}
	buf := make([]byte, 0, fi.Size()+1)
	tmp := make([]byte, 32768)
	for {
		n, rerr := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if int64(len(buf)) > maxBytes { // the file grew while we read it
			return nil, false, refuse(what + " is larger than " + strconv.FormatInt(maxBytes, 10) + " bytes; refusing")
		}
		if rerr != nil {
			break
		}
	}
	return buf, true, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on supported platforms; a fixed fallback still keeps O_EXCL safe
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

// WriteFile atomically replaces name with data (mode 0600 at creation, temp file plus rename).
func (d *Dir) WriteFile(name string, data []byte, what string) error {
	if err := validName(name); err != nil {
		return err
	}
	tmp := "." + name + "." + strconv.Itoa(os.Getpid()) + "." + randHex(6) + ".tmp"
	f, err := d.openFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600, "temp file")
	if err != nil {
		return wrapWrite(err, what, name)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = d.root.Remove(tmp)
		}
	}()
	fi, err := fstat(f)
	if err == nil {
		err = checkOwnerMode(fi, "temp file", tmp, 0o077, false)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return wrapWrite(err, what, name)
	}
	if err = d.root.Rename(tmp, name); err != nil {
		return wrapWrite(err, what, name)
	}
	cleanup = false
	_ = d.f.Sync()
	return nil
}

func wrapWrite(err error, what, name string) error {
	var we *wizerr.Error
	if errors.As(err, &we) {
		return err
	}
	return refuse("cannot write " + what + " " + p(name) + ": " + sanitize.Short(errText(err)))
}

// CreateExclusive writes a new file with O_EXCL (it never replaces an existing one) and mode perm, through a temp
// file and a hard link-free rename: the file appears complete or not at all.  perm is applied at creation.
func (d *Dir) CreateExclusive(name string, data []byte, perm fs.FileMode, what string) error {
	if err := validName(name); err != nil {
		return err
	}
	if _, err := d.root.Lstat(name); err == nil {
		return refuse(what + " already exists; refusing to replace it: " + p(name))
	}
	tmp := "." + name + "." + randHex(6) + ".tmp"
	f, err := d.openFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm, "temp file")
	if err != nil {
		return wrapWrite(err, what, name)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = d.root.Remove(tmp)
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// os.Root has no exclusive rename; Link fails if the destination exists, which is the O_EXCL we want.
		err = d.root.Link(tmp, name)
	}
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return refuse(what + " already exists; refusing to replace it: " + p(name))
		}
		return wrapWrite(err, what, name)
	}
	_ = d.root.Remove(tmp)
	cleanup = false
	_ = d.f.Sync()
	return nil
}

// ---------------------------------------------------------------------------------------------------------------
// flock
// ---------------------------------------------------------------------------------------------------------------

// Lock takes an exclusive flock on the sidecar file name (created 0600, O_NOFOLLOW, fstat-checked) and waits at
// most timeout or until ctx is done.  The returned function releases it.  A process that dies holding the lock
// releases it, because flock locks belong to the open file description.
func (d *Dir) Lock(ctx context.Context, name string, timeout time.Duration) (func(), error) {
	if err := validName(name); err != nil {
		return nil, err
	}
	f, err := d.openFile(name, os.O_RDWR|os.O_CREATE, 0o600, "lock file")
	if err != nil {
		return nil, wrapWrite(err, "lock file", name)
	}
	fi, err := fstat(f)
	if err == nil {
		err = checkOwnerMode(fi, "lock file", name, 0o077, false)
	}
	if err != nil {
		_ = f.Close()
		return nil, wrapWrite(err, "lock file", name)
	}
	sc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, refuse("cannot lock " + p(name))
	}
	deadline := time.Now().Add(timeout)
	for {
		var ferr error
		if cerr := sc.Control(func(fd uintptr) { ferr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB) }); cerr != nil {
			_ = f.Close()
			return nil, refuse("cannot lock " + p(name))
		}
		if ferr == nil {
			break
		}
		if !errors.Is(ferr, syscall.EWOULDBLOCK) && !errors.Is(ferr, syscall.EAGAIN) && !errors.Is(ferr, syscall.EINTR) {
			_ = f.Close()
			return nil, refuse("cannot lock " + p(name) + ": " + sanitize.Short(ferr.Error()))
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, refuse("could not take the token lock within "+strconv.Itoa(int(timeout/time.Second))+"s").
				WithDetail("kind", "lock_timeout")
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctxErr(ctx)
		case <-time.After(pollInterval):
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = sc.Control(func(fd uintptr) { _ = syscall.Flock(int(fd), syscall.LOCK_UN) })
			_ = f.Close()
		})
	}, nil
}

func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return wizerr.New(wizerr.Deadline, "the overall per-call deadline passed while waiting for a lock")
	}
	return wizerr.New(wizerr.Deadline, "cancelled while waiting for a lock")
}

// ---------------------------------------------------------------------------------------------------------------
// Path-level helpers
// ---------------------------------------------------------------------------------------------------------------

// ReadPrivateFile reads path from a verified private directory.  found is false when the directory or the file is
// missing.
func ReadPrivateFile(path string, maxBytes int64, what string) (data []byte, found bool, err error) {
	dir, name := filepath.Split(filepath.Clean(path))
	d, err := OpenDir(dir, PrivateDir, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer d.Close()
	return d.ReadFile(name, maxBytes, what)
}

// WritePrivateFile atomically writes path in a private directory, creating the directory 0700 when missing.
func WritePrivateFile(path string, data []byte, what string) error {
	dir, name := filepath.Split(filepath.Clean(path))
	d, err := OpenDir(dir, PrivateDir, true)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.WriteFile(name, data, what)
}

// WithFileLock runs fn while holding the flock on the sidecar file at path (directory verified, created 0700).
func WithFileLock(ctx context.Context, path string, timeout time.Duration, fn func() error) error {
	dir, name := filepath.Split(filepath.Clean(path))
	d, err := OpenDir(dir, PrivateDir, true)
	if err != nil {
		return err
	}
	defer d.Close()
	unlock, err := d.Lock(ctx, name, timeout)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// ReadPublicFile reads a file that holds no secret, such as a CA bundle named in config.json.  Unlike the private files it may be
// owned by root and readable by everyone, and a symlink to it is followed (system bundles are often links).  It must be a regular
// file owned by root or by the effective uid, writable by nobody else, and no larger than maxBytes.  Errors never echo content.
func ReadPublicFile(path string, maxBytes int64, what string) ([]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, refuse(what + " path cannot be resolved: " + p(path))
	}
	// #nosec G304 -- fp-check: the path comes from the private config.json, not from a flag, the environment or a peer; the
	// descriptor is fstat-checked (regular file, owner, not group or other writable, size) before a byte is read.
	f, err := os.OpenFile(abs, os.O_RDONLY|oCloexec|oNonblock, 0)
	if err != nil {
		return nil, refuse(what + " cannot be opened: " + p(path))
	}
	defer f.Close()
	fi, err := fstat(f)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, refuse(what + " is not a regular file: " + p(path))
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) != 0 && int(st.Uid) != geteuid()) {
		return nil, refuse(what + " is not owned by root or the current user: " + p(path))
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, refuse(what + " is writable by group or other (mode " + strconv.FormatUint(uint64(fi.Mode().Perm()), 8) + "); refusing: " + p(path))
	}
	if fi.Size() > maxBytes {
		return nil, wizerr.New(wizerr.LimitExceeded, what+" is larger than "+strconv.FormatInt(maxBytes, 10)+" bytes")
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(buf)) > maxBytes {
		return nil, refuse(what + " cannot be read within " + strconv.FormatInt(maxBytes, 10) + " bytes: " + p(path))
	}
	return buf, nil
}
