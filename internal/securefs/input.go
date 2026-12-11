// SPDX-License-Identifier: Apache-2.0

package securefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
)

// Input files.

func under(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// openPinnedRoot opens resolved (an absolute path) as an os.Root by walking it from "/" one component at a time, each step relative
// to the handle of the step before: a component must be a real directory (Lstat through the parent handle), and the directory that
// is then opened must be the very inode Lstat reported.  So no component of the path, the root included, is a symlink, and the
// result is a handle reached through real directories only.  This is atomic per step and cannot be defeated by swapping any
// component for a symlink at any moment: a swap before a step makes the Lstat or the inode comparison fail, and a swap after a
// step cannot matter, because the walk continues from the handle and not from the name.  (An earlier version Lstat-ed every
// path prefix by name and compared only the last with the handle; swapping an ancestor between those calls passed.)
func openPinnedRoot(resolved string) (*os.Root, error) {
	if !filepath.IsAbs(resolved) || filepath.Clean(resolved) != resolved {
		return nil, errors.New("root path is not absolute and clean")
	}
	cur, err := os.OpenRoot(string(os.PathSeparator))
	if err != nil {
		return nil, err
	}
	if resolved == string(os.PathSeparator) {
		return cur, nil
	}
	for _, part := range strings.Split(strings.Trim(resolved, string(os.PathSeparator)), string(os.PathSeparator)) {
		fi, err := cur.Lstat(part)
		if err != nil {
			_ = cur.Close()
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			_ = cur.Close()
			return nil, errors.New("root path component is not a real directory")
		}
		next, err := cur.OpenRoot(part)
		_ = cur.Close()
		if err != nil {
			return nil, err
		}
		nfi, err := next.Stat(".")
		if err != nil || !os.SameFile(fi, nfi) {
			_ = next.Close()
			return nil, errors.New("root path component changed while it was being opened")
		}
		cur = next
	}
	return cur, nil
}

// ReadInputFile reads a user-named input file (a query file, a variables file).  The path must resolve, after
// filepath.EvalSymlinks of its parent, to a place under allowedRoot, and never under any of the forbidden directories
// (the token directory).  The root is opened once, by a symlink-free walk (openPinnedRoot); the file is opened through that os.Root with
// O_NOFOLLOW on the final component, must be a regular file owned by the effective uid, and must be within maxBytes.  Errors
// never echo file content.
func ReadInputFile(path, allowedRoot string, forbidden []string, maxBytes int64) ([]byte, error) {
	return readInputFile(path, allowedRoot, forbidden, maxBytes, false)
}

// ReadInputFileExactRoot is ReadInputFile for a root whose whole path is already symlink-free (the stored workspace path plus
// "/reports").  The ancestors are not resolved: a symlink anywhere in the root's path is refused, and openPinnedRoot walks the
// full path, so replacing the workspace directory (or any ancestor) with a symlink cannot move the root, with or without a race.
func ReadInputFileExactRoot(path, allowedRoot string, forbidden []string, maxBytes int64) ([]byte, error) {
	return readInputFile(path, allowedRoot, forbidden, maxBytes, true)
}

func readInputFile(path, allowedRoot string, forbidden []string, maxBytes int64, exactRoot bool) ([]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, refuse("input path cannot be resolved: " + p(path))
	}
	// The root's ANCESTORS are resolved (a symlinked home or /tmp is normal); the root directory itself must be a real directory.
	// A root that is a symlink cannot be told apart from a symlink an attacker has just swapped in, so it is refused.
	absRoot, err := filepath.Abs(allowedRoot)
	if err != nil {
		return nil, refuse("input root cannot be resolved: " + p(allowedRoot))
	}
	rootParent, err := filepath.EvalSymlinks(filepath.Dir(absRoot))
	if err != nil {
		return nil, refuse("input root does not exist: " + p(allowedRoot))
	}
	if exactRoot && rootParent != filepath.Dir(absRoot) {
		return nil, refuse("input root path contains a symlink: " + p(allowedRoot))
	}
	rootResolved := filepath.Join(rootParent, filepath.Base(absRoot))
	// Pin the root first: open it ONCE, now, by a walk that proves no component of the path, the root itself included,
	// is a symlink.  Every later read goes through this handle, so replacing
	// <workspace>/reports with a symlink at any later moment cannot redirect a read to another directory.  The path-based
	// steps below only decide WHICH file inside the root to open.
	root, err := openPinnedRoot(rootResolved)
	if err != nil {
		return nil, refuse("input root is a symlink, has a symlink in its path, or changed while it was being opened: " + p(allowedRoot))
	}
	defer root.Close()
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, refuse("input directory cannot be resolved: " + p(filepath.Dir(abs)))
	}
	full := filepath.Join(parent, filepath.Base(abs))
	rel, err := filepath.Rel(rootResolved, full)
	if err != nil || rel == "." || !under(full, rootResolved) {
		return nil, refuse("input file is outside the allowed input directory: " + p(path))
	}
	for _, f := range forbidden {
		if fr, ferr := filepath.EvalSymlinks(f); ferr == nil {
			f = fr
		}
		if under(full, f) {
			return nil, refuse("input file is in a protected directory: " + p(path))
		}
	}
	// No symlink may lead OUTSIDE the input root; a symlink that stays inside it may be followed.
	// A final-component link is resolved here, must land inside the root and outside every protected directory, and the
	// file that is opened is the link's target, through the pinned os.Root and with O_NOFOLLOW.  A link swapped in afterwards that
	// points outside the root is refused by os.Root; one that points inside the root is followed, which is allowed.
	if target, terr := filepath.EvalSymlinks(full); terr == nil && target != full {
		if !under(target, rootResolved) {
			return nil, refuse("input file is a symlink leading outside the allowed input directory: " + p(path))
		}
		for _, f := range forbidden {
			if fr, ferr := filepath.EvalSymlinks(f); ferr == nil {
				f = fr
			}
			if under(target, f) {
				return nil, refuse("input file is a symlink into a protected directory: " + p(path))
			}
		}
		if trel, rerr := filepath.Rel(rootResolved, target); rerr == nil && trel != "." {
			rel = trel
		}
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|oNofollow|oCloexec|oNonblock, 0)
	if err != nil {
		if fi, lerr := root.Lstat(rel); errors.Is(err, syscall.ELOOP) || (lerr == nil && fi.Mode()&os.ModeSymlink != 0) {
			return nil, refuse("input file is a symlink; refusing: " + p(path))
		}
		return nil, refuse("input file cannot be opened: " + p(path))
	}
	defer f.Close()
	fi, err := fstat(f)
	if err != nil {
		return nil, refuse("input file cannot be read: " + p(path))
	}
	if !fi.Mode().IsRegular() {
		return nil, refuse("input is not a regular file: " + p(path))
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != geteuid() {
		return nil, refuse("input file is not owned by the current user: " + p(path))
	}
	// A hard link is another name for the same inode: a link to the token cache placed inside the input root passes every
	// path check above, so a file with more than one name is refused whatever the path says.
	if st.Nlink > 1 {
		return nil, refuse("input file has more than one hard link; refusing: " + p(path))
	}
	// Second guard, independent of paths and of the link count: the opened file must not be a file of a protected directory.
	if sameAsProtected(fi, forbidden) {
		return nil, refuse("input file is a file of a protected directory: " + p(path))
	}
	if fi.Size() > maxBytes {
		return nil, wizerr.New(wizerr.LimitExceeded, "input file is larger than "+strconv.FormatInt(maxBytes, 10)+" bytes")
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, refuse("input file cannot be read: " + p(path))
	}
	if int64(len(buf)) > maxBytes {
		return nil, wizerr.New(wizerr.LimitExceeded, "input file is larger than "+strconv.FormatInt(maxBytes, 10)+" bytes")
	}
	return buf, nil
}

// sameAsProtected reports whether fi is the same inode as a regular file directly inside one of the protected directories
// (the token cache, the lock files, config.json).  It is a second line behind the path checks and the link count: it also holds
// if a path-resolution bug ever lets the open land on a protected file itself.
func sameAsProtected(fi os.FileInfo, dirs []string) bool {
	for _, d := range dirs {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			d = r
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if info, ierr := e.Info(); ierr == nil && info.Mode().IsRegular() && os.SameFile(fi, info) {
				return true
			}
		}
	}
	return false
}
