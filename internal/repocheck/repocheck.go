// Package repocheck holds the repository-level controls that are not part of the binary: the module-path allowlist of
// and the security-critical hash of the control.  It is used by `go test` and by tools/repocheck, which
// CI runs before every build.  It is not linked into the wiz-graph-client binary (an RT5 test asserts that).
//
// Standard library only.
package repocheck

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// AllowedModules is the exact module-path allowlist of the control: the two runtime dependencies, plus the two modules that
// appear in go.sum only (graph pruning keeps them out of the build).  Paths are compared exactly, never by prefix.
var AllowedModules = map[string]bool{
	"github.com/vektah/gqlparser/v2":  true,
	"go.yaml.in/yaml/v3":              true,
	"github.com/agnivade/levenshtein": true,
	"github.com/stretchr/testify":     true,
}

// DeniedPrefixes are explicit denies, matched on path-segment boundaries: the live typosquat go-yaml.in (one character
// from go.yaml.in), the archived gopkg.in/yaml.v3, and the archived upstream github.com/go-yaml.
var DeniedPrefixes = []string{"go-yaml.in", "gopkg.in/yaml.v3", "github.com/go-yaml"}

// KnownSums are the go.sum lines vetted by a design note dependency note (and, for yaml v3.0.5,
// the sumdb-verified line the module graph selects in Phase 1).  A go.sum line for an allowed module whose hash is not
// in this table is a violation: a re-tagged or substituted module changes the hash.
var KnownSums = map[string]string{
	"github.com/agnivade/levenshtein v1.2.2":        "h1:fI8RgiztYX1Nn5pBHHqQ9EMCCklhrmXqPRIedFmx5M4=",
	"github.com/agnivade/levenshtein v1.2.2/go.mod": "h1:QVVI16kDrtSuwcpd0p1+xMC6Z/VfhtCyDIjcwga4/DU=",
	"github.com/stretchr/testify v1.12.1":           "h1:EuwCh5fleGS7H32xRwO3wRGT7DxrDhLAT6FF8MpWDWE=",
	"github.com/stretchr/testify v1.12.1/go.mod":    "h1:MDEgiDPPsNp5cuIrHPPCyornHKgEVbtFUmoNlxoYthg=",
	"github.com/vektah/gqlparser/v2 v2.5.64":        "h1:N32yM6hQ6Kd5RdjCCEJsUrbCebVoA9yLLMOIa88Mkk0=",
	"github.com/vektah/gqlparser/v2 v2.5.64/go.mod": "h1:nILRSUbsWDTuf8hSmAgFxuYh0SaMZdkvl6JSEbkJX8g=",
	"go.yaml.in/yaml/v3 v3.0.5":                     "h1:N6y/pJk8buWs9NY5ERU2HSMfm+IuD/OtfdAnq6kESPw=",
	"go.yaml.in/yaml/v3 v3.0.5/go.mod":              "h1:HVTZu1O7/Vkt2N+BFy8Zza+lnLsABggaTM2ZpNIGuKg=",
	"go.yaml.in/yaml/v3 v3.0.6":                     "h1:zcDfvjXEqTQmpjniUBLc91xYJMB2c4QOFxEF/LCEckM=",
	"go.yaml.in/yaml/v3 v3.0.6/go.mod":              "h1:HVTZu1O7/Vkt2N+BFy8Zza+lnLsABggaTM2ZpNIGuKg=",
}

// Pinned versions (the control (1)).
const (
	GqlparserVersion = "v2.5.64"
	MinToolchain     = "go1.27.4"
)

func underDenied(path string) string {
	for _, d := range DeniedPrefixes {
		if path == d || strings.HasPrefix(path, d+"/") {
			return d
		}
	}
	return ""
}

var pseudoVersion = regexp.MustCompile(`-[0-9]{14}-[0-9a-f]{12}$`)

// CheckSum validates go.sum: every line is "<path> <version>[/go.mod] h1:<hash>" with an allowlisted path (exact
// match), no denied path, and a hash equal to the vetted one.  It returns one message per violation.
func CheckSum(goSum []byte) []string {
	var bad []string
	sc := bufio.NewScanner(bytes.NewReader(goSum))
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		f := strings.Fields(text)
		if len(f) != 3 {
			bad = append(bad, fmt.Sprintf("go.sum:%d: malformed line", line))
			continue
		}
		path, ver, sum := f[0], f[1], f[2]
		if d := underDenied(path); d != "" {
			bad = append(bad, fmt.Sprintf("go.sum:%d: module %q is on the deny list (%s)", line, path, d))
			continue
		}
		if !AllowedModules[path] {
			bad = append(bad, fmt.Sprintf("go.sum:%d: module %q is not on the allowlist", line, path))
			continue
		}
		if pseudoVersion.MatchString(strings.TrimSuffix(ver, "/go.mod")) {
			bad = append(bad, fmt.Sprintf("go.sum:%d: %s uses a pseudo-version", line, path))
		}
		want, known := KnownSums[path+" "+ver]
		if !known {
			bad = append(bad, fmt.Sprintf("go.sum:%d: %s %s is not a vetted version", line, path, ver))
		} else if want != sum {
			bad = append(bad, fmt.Sprintf("go.sum:%d: %s %s has hash %s, vetted hash is %s", line, path, ver, sum, want))
		}
	}
	return bad
}

// CheckMod validates go.mod: the module's own path, the go and toolchain lines, exact pins, no replace or exclude
// directive, and allowlisted requirement paths.  ownModule is the repository's module path (allowed in go.mod only).
func CheckMod(goMod []byte) []string {
	var bad []string
	var block string
	required := map[string]string{}
	sawToolchain, sawGo, sawGodebug := false, false, false
	var godebugs []string
	toolchainLine := ""
	sc := bufio.NewScanner(bytes.NewReader(goMod))
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if i := strings.Index(text, "//"); i >= 0 {
			text = strings.TrimSpace(text[:i])
		}
		if text == "" {
			continue
		}
		f := strings.Fields(text)
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
			f = append([]string{block}, f...)
		} else if len(f) == 2 && f[1] == "(" {
			block = f[0]
			continue
		}
		switch f[0] {
		case "module":
		case "go":
			sawGo = true
			if len(f) != 2 || f[1] != "1.25" {
				bad = append(bad, fmt.Sprintf("go.mod:%d: the go directive must be 1.25", line))
			}
		case "toolchain":
			sawToolchain = true
			if len(f) == 2 {
				toolchainLine = f[1]
			}
			if len(f) != 2 || f[1] != MinToolchain {
				bad = append(bad, fmt.Sprintf("go.mod:%d: the toolchain directive must be %s", line, MinToolchain))
			}
		case "godebug":
			sawGodebug = true
			godebugs = append(godebugs, strings.Join(f[1:], " "))
		case "replace", "exclude":
			bad = append(bad, fmt.Sprintf("go.mod:%d: %s directives are not allowed", line, f[0]))
		case "require":
			if len(f) != 3 {
				bad = append(bad, fmt.Sprintf("go.mod:%d: malformed require", line))
				continue
			}
			required[f[1]] = f[2]
		case "retract":
		default:
			bad = append(bad, fmt.Sprintf("go.mod:%d: unexpected directive %q", line, f[0]))
		}
	}
	if !sawGo || !sawToolchain {
		bad = append(bad, "go.mod: the go and toolchain directives are both required")
	}
	if !sawGodebug {
		bad = append(bad, "go.mod: `godebug default=go1.N` is required so the binary does not run with Go 1.25 runtime defaults")
	}
	// / 3.4: exactly one godebug directive, `default=go1.N`, with N the minor version of the toolchain line.  Any other
	// godebug setting (http2debug, tlsrsakex, ...) changes runtime behaviour the review did not see.
	if m := goVersion.FindStringSubmatch("go" + strings.TrimPrefix(toolchainLine, "go")); m != nil && sawGodebug {
		want := "default=go" + m[1] + "." + m[2]
		if len(godebugs) != 1 || godebugs[0] != want {
			bad = append(bad, fmt.Sprintf("go.mod: the only godebug directive must be %q (the toolchain's minor version), found %q", want, godebugs))
		}
	}
	paths := make([]string, 0, len(required))
	for p := range required {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		v := required[p]
		if d := underDenied(p); d != "" {
			bad = append(bad, fmt.Sprintf("go.mod: requirement %q is on the deny list (%s)", p, d))
			continue
		}
		if !AllowedModules[p] {
			bad = append(bad, fmt.Sprintf("go.mod: requirement %q is not on the allowlist", p))
			continue
		}
		if pseudoVersion.MatchString(v) {
			bad = append(bad, fmt.Sprintf("go.mod: %s is pinned to a pseudo-version", p))
		}
		if p == "github.com/vektah/gqlparser/v2" && v != GqlparserVersion {
			bad = append(bad, fmt.Sprintf("go.mod: gqlparser must be pinned at exactly %s, not %s", GqlparserVersion, v))
		}
		if p == "go.yaml.in/yaml/v3" && v != "v3.0.6" {
			bad = append(bad, fmt.Sprintf("go.mod: go.yaml.in/yaml/v3 must be pinned at exactly v3.0.6, not %s", v))
		}
	}
	if _, ok := required["github.com/vektah/gqlparser/v2"]; !ok {
		bad = append(bad, "go.mod: gqlparser/v2 is not required")
	}
	return bad
}

var goVersion = regexp.MustCompile(`^go([0-9]+)\.([0-9]+)(?:\.([0-9]+))?`)

// ToolchainOK reports whether a Go version string (runtime.Version() or `go env GOVERSION`) meets the control minimum:
// go1.27.4 or later, or go1.26.11 or later.  Go 1.25 and older are refused (end of life, known TLS and X.509 flaws).
func ToolchainOK(v string) bool {
	m := goVersion.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	var n [3]int
	for i := 0; i < 3; i++ {
		if m[i+1] != "" {
			_, _ = fmt.Sscanf(m[i+1], "%d", &n[i])
		}
	}
	switch {
	case n[0] != 1:
		return n[0] > 1
	case n[1] > 27:
		return true
	case n[1] == 27:
		return n[2] >= 4
	case n[1] == 26:
		return n[2] >= 11
	}
	return false
}

// ---------------------------------------------------------------------------------------------------------------
// the hash over the security-critical files
// ---------------------------------------------------------------------------------------------------------------

// ReadRepoFile reads a repository-relative file through an os.Root opened on the repository, so a listed path or a
// symlink inside the repository cannot lead a read outside it.
func ReadRepoFile(root, rel string) ([]byte, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.ReadFile(filepath.ToSlash(rel))
}

// ListFile is the repository-relative name of the list.
const ListFile = "SECURITY-CRITICAL.txt"

// ApprovedFile is where the user commits the approved hash after review.  The engineer never
// creates it.
const ApprovedFile = "security/hash-record.txt"

// ReadList returns the listed paths, sorted.  '#' starts a comment; blank lines are ignored.
func ReadList(root string) ([]string, error) {
	data, err := ReadRepoFile(root, ListFile)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if filepath.IsAbs(l) || strings.Contains(l, "..") || strings.ContainsAny(l, "\\\x00") {
			return nil, fmt.Errorf("%s: unsafe path %q", ListFile, l)
		}
		if seen[l] {
			return nil, fmt.Errorf("%s: %q is listed twice", ListFile, l)
		}
		seen[l] = true
		out = append(out, l)
	}
	sort.Strings(out)
	return out, nil
}

// ListedFiles expands the list: a line ending in "/" stands for every regular file below that directory (symlinks and
// __pycache__ are skipped, so a corpus directory is bound file by file), any other line is one file.  Sorted, unique.
func ListedFiles(root string) ([]string, error) {
	entries, err := ReadList(root)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e, "/") {
			set[e] = true
			continue
		}
		base := filepath.Join(root, filepath.FromSlash(e))
		n := 0
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				if d.Name() == "__pycache__" {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			set[filepath.ToSlash(rel)] = true
			n++
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e, err)
		}
		if n == 0 {
			return nil, fmt.Errorf("%s: the listed directory holds no files", e)
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out, nil
}

// Hash is the control hash: sha256 over the text of `sha256sum` lines ("<hex>  <path>\n") for the listed files (directory
// entries expanded, see ListedFiles), sorted by path.  It can be reproduced with coreutils:
//
//	grep -v '^#' SECURITY-CRITICAL.txt | grep . | LC_ALL=C sort | while read p; do case "$p" in */) find "$p" -type f -not -path '*/__pycache__/*';; *) echo "$p";; esac; done | LC_ALL=C sort -u | xargs sha256sum | sha256sum
func Hash(root string) (string, []string, error) {
	files, err := ListedFiles(root)
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	for _, f := range files {
		data, err := ReadRepoFile(root, f)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %w", f, err)
		}
		sum := sha256.Sum256(data)
		buf.WriteString(hex.EncodeToString(sum[:]) + "  " + f + "\n")
	}
	total := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(total[:]), files, nil
}

// walkDirs are the directories whose every file is code or code-adjacent: a file there that is not on the list is not bound by
// the control hash.  Data lives in directories named testdata (the go command ignores them) or in __pycache__.
//
// python stays on the list although the directory no longer exists (the Python bridge moved to the wrapper directory of the workspace repository,
// design change 2026-12-03 (c)): nothing under it is listed, so a python/ directory that reappears here is reported as unbound code.
var walkDirs = []string{"cmd", "internal", "python", "tools"}

// buildExts are the file extensions the go command compiles, assembles, links or hands to a C toolchain.  Outside walkDirs a
// file with one of them is a build input that the hash would not see (a .syso, for one, links into the binary without any
// declaration in a Go file; the fix), so it must be on the list too.
var buildExts = map[string]bool{
	".go": true, ".s": true, ".S": true, ".sx": true, ".syso": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true,
	".hh": true, ".hpp": true, ".hxx": true, ".m": true, ".f": true, ".F": true, ".for": true, ".f90": true, ".swig": true, ".swigcxx": true,
	".rc": true,
}

// Unlisted returns the files that the control hash does not bind and should.  The rule is inverted since the fix: under cmd/, internal/,
// python/ and tools/ EVERY file that is not data must be on the list, whatever its extension or type (a symlink, a FIFO or a
// .syso is reported like a .go file); outside those directories every file the go command can build (buildExts) must be on the
// list.  Data is a directory named testdata (the go command never builds it) or __pycache__, and the .git directory.
// Only a listed file or a file inside a listed directory counts as listed.
func Unlisted(root string) ([]string, error) {
	listed, err := ListedFiles(root)
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	for _, l := range listed {
		in[l] = true
	}
	isWalk := func(rel string) bool {
		first, _, _ := strings.Cut(rel, "/")
		for _, d := range walkDirs {
			if first == d {
				return true
			}
		}
		return false
	}
	var missing []string
	err = filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if e.IsDir() {
			if rel == ".git" || e.Name() == "testdata" || e.Name() == "__pycache__" {
				return fs.SkipDir
			}
			return nil
		}
		if rel == ".git" { // a worktree's .git is a file
			return nil
		}
		if in[rel] {
			return nil
		}
		if isWalk(rel) || buildExts[filepath.Ext(rel)] {
			missing = append(missing, rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(missing)
	return missing, nil
}

// SubstitutionFiles returns the files and directories in the repository that make the go command compile different source than
// go.mod, go.sum and the control hash describe: go.work and go.work.sum anywhere in the tree (a workspace file can
// replace any module), and any directory named vendor (plain `go build`, `go test` and `go vet` use it automatically).  The
// .git directory is not searched.
func SubstitutionFiles(root string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if e.IsDir() && rel == ".git" {
			return fs.SkipDir
		}
		switch e.Name() {
		case "go.work", "go.work.sum":
			found = append(found, rel)
		case "vendor":
			if e.IsDir() {
				found = append(found, rel+"/")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(found)
	return found, nil
}

// refusedFlags are GOFLAGS entries that change what the go command compiles or from where it reads it: a workspace-free
// build must not be told to overlay files, run a wrapper around the compiler, read another module file or package directory,
// or fetch modules unverified.
var refusedFlags = map[string]bool{
	"-overlay": true, "-toolexec": true, "-modfile": true, "-pkgdir": true, "-insecure": true,
}

// BuildEnvProblems judges the effective go settings of the current run, as `go env -json` prints them (that includes values
// set with `go env -w`), and returns one message per setting that can make the toolchain compile code other than the code
// the control hash and go.sum describe.  derivedGOROOT is what the go command reports as GOROOT when neither the GOROOT variable
// nor the GOENV file is consulted (`env -u GOROOT GOENV=off go env GOROOT`): any other effective GOROOT replaces the
// standard library and the compiler (the fix follow-up, reproduced).  scripts/guard.sh applies the same rules to `make`.
func BuildEnvProblems(eff map[string]string, derivedGOROOT string) []string {
	var bad []string
	if w := eff["GOWORK"]; w != "" && w != "off" {
		bad = append(bad, "GOWORK is "+w+": a go.work file replaces modules without touching go.mod, go.sum or the hash; use GOWORK=off")
	}
	if g := eff["GOROOT"]; g != derivedGOROOT {
		bad = append(bad, "GOROOT is "+g+", not the toolchain's own "+derivedGOROOT+": a different GOROOT supplies a different standard library and compiler; unset GOROOT (and remove it from the GOENV file)")
	}
	if c := eff["GOCACHEPROG"]; c != "" {
		bad = append(bad, "GOCACHEPROG is "+c+": an external cache program can return any object for any compile; unset it")
	}
	if x := eff["GOEXPERIMENT"]; x != "" {
		bad = append(bad, "GOEXPERIMENT is "+x+": it selects other runtime and library code; unset it")
	}
	switch m := eff["GO111MODULE"]; m {
	case "", "on", "auto":
	default:
		bad = append(bad, "GO111MODULE is "+m+": outside module mode go.mod and go.sum are not consulted")
	}
	if t := eff["GOTOOLCHAIN"]; strings.Contains(t, "path") {
		bad = append(bad, "GOTOOLCHAIN is "+t+": a toolchain found on PATH is not downloaded from the checksum-verified proxy")
	}
	for _, f := range strings.Fields(eff["GOFLAGS"]) {
		name, val, _ := strings.Cut(f, "=")
		name = "-" + strings.TrimLeft(name, "-")
		switch {
		case refusedFlags[name]:
			bad = append(bad, "GOFLAGS contains "+f+": it changes what the go command builds or fetches")
		case name == "-mod" && val != "readonly":
			bad = append(bad, "GOFLAGS contains "+f+": only -mod=readonly is accepted (-mod=mod rewrites go.mod, -mod=vendor reads vendor/)")
		}
	}
	return bad
}

// ReadApproved returns the approved hash, or found=false when the file does not exist yet (the phase has not been
// approved).  A malformed file is an error.
func ReadApproved(root string) (hash string, found bool, err error) {
	data, err := ReadRepoFile(root, ApprovedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	h := strings.TrimSpace(string(data))
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(h) {
		return "", true, fmt.Errorf("%s is not a 64-digit lower-case hex sha256", ApprovedFile)
	}
	return h, true, nil
}
