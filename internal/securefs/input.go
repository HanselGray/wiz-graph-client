package securefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
)

// Input files.

func under(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// pinRoot proves that root, opened by path, is the directory that path names now and that no component of the path is a symlink:
// every prefix of the (already symlink-free) resolved path must be a real directory, and the last one must be the same file as
// the open handle.  A swap that happened before the open leaves a symlink (or another directory) at the path and fails here,
// whatever the order of the swap and the open; a swap after this point cannot matter, because nothing reads by path any more.
func pinRoot(root *os.Root, resolved string) error {
	if !filepath.IsAbs(resolved) {
		return errors.New("root path is not absolute")
	}
	cur := string(os.PathSeparator)
	parts := strings.Split(strings.Trim(resolved, string(os.PathSeparator)), string(os.PathSeparator))
	var last os.FileInfo
	for i := -1; i < len(parts); i++ {
		if i >= 0 && parts[i] != "" {
			cur = filepath.Join(cur, parts[i])
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return errors.New("root path component is not a real directory")
		}
		last = fi
	}
	hfi, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(last, hfi) {
		return errors.New("root handle is not the directory at the root path")
	}
	return nil
}

// ReadInputFile reads a user-named input file (a query file, a variables file).  The path must resolve, after
// filepath.EvalSymlinks of its parent, to a place under allowedRoot, and never under any of the forbidden directories
// (the token directory).  The root is opened once and pinned (pinRoot); the file is opened through that os.Root with
// O_NOFOLLOW on the final component, must be a regular file owned by the effective uid, and must be within maxBytes.  Errors
// never echo file content.
func ReadInputFile(path, allowedRoot string, forbidden []string, maxBytes int64) ([]byte, error) {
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
	rootResolved := filepath.Join(rootParent, filepath.Base(absRoot))
	// Pin the root first: open it ONCE, now, and prove that the handle is the directory the path names and that no
	// component of the path, the root itself included, is a symlink.  Every later read goes through this handle, so replacing
	// <workspace>/reports with a symlink at any later moment cannot redirect a read to another directory.  The path-based
	// steps below only decide WHICH file inside the root to open.
	root, err := os.OpenRoot(rootResolved)
	if err != nil {
		return nil, refuse("input root cannot be opened: " + p(allowedRoot))
	}
	defer root.Close()
	if err := pinRoot(root, rootResolved); err != nil {
		return nil, refuse("input root is a symlink or changed while it was being opened: " + p(allowedRoot))
	}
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
	//(b), settled 2026-11-12: no symlink may lead OUTSIDE the input root; a symlink that stays inside it may be followed.
	// A final-component link is resolved here, must land inside the root and outside every protected directory, and the
	// file that is opened is the link's target, through the pinned os.Root and with O_NOFOLLOW.  A link swapped in afterwards that
	// points outside the root is refused by os.Root; one that points inside the root is followed, which the control allows.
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
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != geteuid() {
		return nil, refuse("input file is not owned by the current user: " + p(path))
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
