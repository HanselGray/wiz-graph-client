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

// ReadInputFile reads a user-named input file (a query file, a variables file).  The path must resolve, after
// filepath.EvalSymlinks of its parent, to a place under allowedRoot, and never under any of the forbidden directories
// (the token directory).  The file is opened through an os.Root opened on allowedRoot with O_NOFOLLOW on the final
// component, must be a regular file owned by the effective uid, and must be within maxBytes.  Errors never echo file
// content.
func ReadInputFile(path, allowedRoot string, forbidden []string, maxBytes int64) ([]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, refuse("input path cannot be resolved: " + p(path))
	}
	rootResolved, err := filepath.EvalSymlinks(allowedRoot)
	if err != nil {
		return nil, refuse("input root does not exist: " + p(allowedRoot))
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
	// file that is opened is the link's target, through os.Root and with O_NOFOLLOW, so a link swapped in afterwards is refused.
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
	root, err := os.OpenRoot(rootResolved)
	if err != nil {
		return nil, refuse("input root cannot be opened: " + p(allowedRoot))
	}
	defer root.Close()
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
