package repocheck

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// the fix, the fix, the fix and the build-environment follow-up of the 2026-12-03 review.  Anything that makes the go command compile
// different source than go.mod, go.sum and the control hash describe must fail here as well as in `make`, because a plain
// `go test ./...` (CI, an IDE, a reader) never passes through the Makefile.

// ---- go.work and vendor/ in the repository ---------------------------------------------------------------------------------

func TestTheRepositoryHoldsNoWorkspaceFileAndNoVendorDirectory(t *testing.T) {
	found, err := SubstitutionFiles(root())
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("these make the go command compile other source than go.mod and go.sum describe: %v", found)
	}
}

func TestSubstitutionFilesFindsWorkspaceFilesAndVendorDirectories(t *testing.T) {
	dir := t.TempDir()
	mk := func(rel string, isDir bool) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if isDir {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			return
		}
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("go.mod", false)
	mk("internal/x/x.go", false)
	mk("vendorish/readme", false) // a name that merely contains the word
	mk("docs/vendor", false)      // a regular FILE called vendor is not a vendor directory
	mk(".git/vendor", true)       // the .git directory is not searched
	mk(".git/go.work", false)     // likewise
	if got, err := SubstitutionFiles(dir); err != nil || len(got) != 0 {
		t.Fatalf("clean tree reported %v %v", got, err)
	}
	mk("go.work", false)
	mk("go.work.sum", false)
	mk("vendor/modules.txt", false)
	mk("internal/x/vendor/y.go", false)
	mk("testdata/go.work", false) // testdata is searched too: a go command run with a directory there would find it
	got, err := SubstitutionFiles(dir)
	want := []string{"go.work", "go.work.sum", "internal/x/vendor/", "testdata/go.work", "vendor/"}
	if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v (%v), want %v", got, err, want)
	}
	if _, err := SubstitutionFiles(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing root must be an error, not an empty answer")
	}
}

// ---- the inverted Unlisted rule ------------------------------------------------------------------------------------

func TestUnlistedReportsEveryNonDataFileUnderTheCodeDirectories(t *testing.T) {
	dir := t.TempDir()
	put := func(rel string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put(ListFile)
	if err := os.WriteFile(filepath.Join(dir, ListFile), []byte("cmd/app/main.go\ninternal/listeddir/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// bound: listed file, a file inside a listed directory
	put("cmd/app/main.go")
	put("internal/listeddir/anything.bin")
	// data: testdata and __pycache__ directories, the .git directory, documentation outside the code directories
	put("internal/x/testdata/fuzz/corpus1")
	put("internal/x/testdata/evil.syso")
	put("python/__pycache__/m.cpython-312.pyc")
	put(".git/hooks/pre-commit")
	put("docs/notes.md")
	put("README.md")
	put("scripts/guard.sh")
	// not bound, under a code directory: every one of these must be reported, whatever its extension
	for _, rel := range []string{
		"cmd/app/zz_evil.syso", "cmd/app/helper.s", "internal/x/x.go", "internal/x/x_test.go", "internal/x/x.c", "internal/x/notes.txt",
		"internal/x/noextension", "python/bridge.py", "tools/gen/data.json", "internal/x/y.h",
	} {
		put(rel)
	}
	// not bound, outside the code directories, but something the go command builds
	put("hack.go")
	put("docs/zz.syso")
	put("semgrep/fixture.s")
	got, err := Unlisted(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cmd/app/helper.s", "cmd/app/zz_evil.syso", "docs/zz.syso", "hack.go", "internal/x/noextension", "internal/x/notes.txt",
		"internal/x/x.c", "internal/x/x.go", "internal/x/x_test.go", "internal/x/y.h", "python/bridge.py",
		"semgrep/fixture.s", "tools/gen/data.json",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got\n %v\nwant\n %v", got, want)
	}
}

func TestUnlistedReportsASymlinkUnderACodeDirectory(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "internal", "x"), 0o755)
	if err := os.WriteFile(filepath.Join(dir, ListFile), []byte("internal/x/real.go\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "internal", "x", "real.go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.go")
	if err := os.WriteFile(outside, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "internal", "x", "link.go")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "internal", "x", "testdata")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	got, err := Unlisted(dir)
	if err != nil || strings.Join(got, ",") != "internal/x/link.go,internal/x/testdata" {
		t.Fatalf("%v %v: a symlink must not pass as a data directory or a listed file", got, err)
	}
}

func TestUnlistedPropagatesListAndWalkErrors(t *testing.T) {
	if _, err := Unlisted(t.TempDir()); err == nil {
		t.Fatal("no list file must be an error")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads unreadable directories")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ListFile), []byte("a.go\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "internal")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(locked, 0o755) }()
	if _, err := Unlisted(dir); err == nil {
		t.Fatal("an unreadable code directory must be an error, not an empty answer")
	}
	if _, err := SubstitutionFiles(dir); err == nil {
		t.Fatal("an unreadable directory must stop the substitution search")
	}
}

// ---- BuildEnvProblems ------------------------------------------------------------------------------------------------------

func TestBuildEnvProblemsTable(t *testing.T) {
	const goroot = "/toolchain/go1.27.4"
	clean := map[string]string{"GOROOT": goroot, "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GO111MODULE": "on", "GOTOOLCHAIN": "auto"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range clean {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	if bad := BuildEnvProblems(clean, goroot); len(bad) != 0 {
		t.Fatalf("a clean environment was refused: %v", bad)
	}
	for name, ok := range map[string]map[string]string{
		"no workspace at all":         with("GOWORK", ""),
		"empty GOFLAGS":               with("GOFLAGS", ""),
		"GOFLAGS with harmless flags": with("GOFLAGS", "-trimpath -mod=readonly -ldflags=-s"),
		"GO111MODULE auto":            with("GO111MODULE", "auto"),
		"GO111MODULE unset":           with("GO111MODULE", ""),
		"a pinned toolchain":          with("GOTOOLCHAIN", "go1.27.4"),
		"local toolchain (the Makefile guard refuses it, a plain test run may use it)": with("GOTOOLCHAIN", "local"),
	} {
		if bad := BuildEnvProblems(ok, goroot); len(bad) != 0 {
			t.Errorf("%s: refused: %v", name, bad)
		}
	}
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"a go.work path":                  {with("GOWORK", "/home/u/go.work"), "GOWORK"},
		"a go.work in a parent directory": {with("GOWORK", "/home/go.work"), "GOWORK"},
		"another GOROOT":                  {with("GOROOT", "/tmp/evil-goroot"), "GOROOT"},
		"an empty GOROOT":                 {with("GOROOT", ""), "GOROOT"},
		"GOCACHEPROG":                     {with("GOCACHEPROG", "python3 prog.py"), "GOCACHEPROG"},
		"GOEXPERIMENT":                    {with("GOEXPERIMENT", "nocoverageredesign"), "GOEXPERIMENT"},
		"GO111MODULE=off":                 {with("GO111MODULE", "off"), "GO111MODULE"},
		"GOTOOLCHAIN=path":                {with("GOTOOLCHAIN", "path"), "GOTOOLCHAIN"},
		"GOTOOLCHAIN=go1.27.4+path":       {with("GOTOOLCHAIN", "go1.27.4+path"), "GOTOOLCHAIN"},
		"-overlay":                        {with("GOFLAGS", "-mod=readonly -overlay=/tmp/o.json"), "-overlay"},
		"--overlay":                       {with("GOFLAGS", "--overlay=/tmp/o.json"), "-overlay"},
		"-toolexec":                       {with("GOFLAGS", "-toolexec=/tmp/wrap"), "-toolexec"},
		"-modfile":                        {with("GOFLAGS", "-modfile=/tmp/go.mod"), "-modfile"},
		"-pkgdir":                         {with("GOFLAGS", "-pkgdir=/tmp/pkg"), "-pkgdir"},
		"-insecure":                       {with("GOFLAGS", "-insecure"), "-insecure"},
		"-mod=mod":                        {with("GOFLAGS", "-mod=mod"), "-mod=mod"},
		"-mod=vendor":                     {with("GOFLAGS", "-mod=vendor"), "-mod=vendor"},
		"-mod with no value":              {with("GOFLAGS", "-mod"), "-mod"},
	} {
		bad := BuildEnvProblems(c.env, goroot)
		if len(bad) != 1 || !strings.Contains(bad[0], c.want) {
			t.Errorf("%s: want exactly one problem naming %q, got %v", name, c.want, bad)
		}
	}
	if bad := BuildEnvProblems(with("GOWORK", "/x", "GOCACHEPROG", "p", "GOROOT", "/y"), goroot); len(bad) != 3 {
		t.Errorf("three bad settings must give three messages: %v", bad)
	}
}

// ---- the same checks against the real go command ----------------------------------------------------------------------------

func goBinary(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	return p
}

// scrubbed returns the environment with every variable in drop removed (names compared exactly).
func scrubbed(env []string, drop ...string) []string {
	var out []string
outer:
	for _, kv := range env {
		for _, d := range drop {
			if strings.HasPrefix(kv, d+"=") {
				continue outer
			}
		}
		out = append(out, kv)
	}
	return out
}

func runGo(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(goBinary(t), args...)
	cmd.Dir = dir
	cmd.Env = env
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %v in %s: %v\n%s", args, dir, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// effectiveGoEnv is what BuildEnvProblems judges: `go env -json` as the current run sees it, and the GOROOT the go command
// derives from its own location when neither the variable nor the GOENV file may speak.
func effectiveGoEnv(t *testing.T, dir string, env []string) (map[string]string, string) {
	t.Helper()
	eff := map[string]string{}
	if err := json.Unmarshal([]byte(runGo(t, dir, env, "env", "-json", "GOWORK", "GOROOT", "GOCACHEPROG", "GOEXPERIMENT", "GO111MODULE", "GOTOOLCHAIN", "GOFLAGS")), &eff); err != nil {
		t.Fatal(err)
	}
	derived := runGo(t, dir, append(scrubbed(env, "GOROOT", "GOENV"), "GOENV=off"), "env", "GOROOT")
	return eff, derived
}

func TestTheGoEnvironmentOfThisRunCannotSubstituteCode(t *testing.T) {
	eff, derived := effectiveGoEnv(t, root(), os.Environ())
	if bad := BuildEnvProblems(eff, derived); len(bad) > 0 {
		t.Fatalf("this `go test` run would compile code that go.mod, go.sum and the control hash do not describe:\n  %s", strings.Join(bad, "\n  "))
	}
}

func TestTheRealGoCommandReportsTheSettingsTheSeededNegativesUse(t *testing.T) {
	base := scrubbed(os.Environ(), "GOWORK", "GOENV", "GOROOT", "GOFLAGS", "GOCACHEPROG", "GOEXPERIMENT", "GO111MODULE", "GOTOOLCHAIN")
	base = append(base, "GOTOOLCHAIN=local")

	// control: a clean directory and an empty GOENV file give no problem
	tmp := t.TempDir()
	empty := filepath.Join(tmp, "empty.env")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	eff, derived := effectiveGoEnv(t, tmp, append(base, "GOENV="+empty))
	if bad := BuildEnvProblems(eff, derived); len(bad) != 0 {
		t.Fatalf("control case refused: %v", bad)
	}

	// a go.work in a PARENT directory of the working directory (the case the fix c)
	ws := t.TempDir()
	sub := filepath.Join(ws, "repo")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "go.mod"), []byte("module example.invalid/repo\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.work"), []byte("go 1.25\n\nuse ./repo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eff, derived = effectiveGoEnv(t, sub, append(base, "GOENV="+empty))
	if bad := BuildEnvProblems(eff, derived); len(bad) != 1 || !strings.Contains(bad[0], "GOWORK") || !strings.Contains(bad[0], "go.work") {
		t.Fatalf("a go.work in a parent directory must be refused: %v (go env GOWORK = %q)", bad, eff["GOWORK"])
	}
	// the same directory with GOWORK=off (what the Makefile exports) is fine
	eff, derived = effectiveGoEnv(t, sub, append(base, "GOENV="+empty, "GOWORK=off"))
	if bad := BuildEnvProblems(eff, derived); len(bad) != 0 {
		t.Fatalf("GOWORK=off must be accepted: %v", bad)
	}
	// GOWORK in the process environment
	eff, derived = effectiveGoEnv(t, tmp, append(base, "GOENV="+empty, "GOWORK="+filepath.Join(ws, "go.work")))
	if bad := BuildEnvProblems(eff, derived); len(bad) != 1 || !strings.Contains(bad[0], "GOWORK") {
		t.Fatalf("GOWORK in the environment must be refused: %v", bad)
	}

	// values a developer persisted with `go env -w` (the GOENV file), which `go env` reports as effective
	fakeRoot := t.TempDir()
	for name, c := range map[string]struct{ line, want string }{
		"GOCACHEPROG in GOENV": {"GOCACHEPROG=/bin/true", "GOCACHEPROG"},
		"GOROOT in GOENV":      {"GOROOT=" + fakeRoot, "GOROOT"},
		"-overlay in GOENV":    {"GOFLAGS=-overlay=/tmp/o.json", "-overlay"},
		"-toolexec in GOENV":   {"GOFLAGS=-toolexec=/tmp/wrap", "-toolexec"},
		"GO111MODULE=off":      {"GO111MODULE=off", "GO111MODULE"},
	} {
		f := filepath.Join(tmp, strings.ReplaceAll(strings.ReplaceAll(name, " ", "_"), "=", "_")+".env")
		if err := os.WriteFile(f, []byte(c.line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		eff, derived := effectiveGoEnv(t, tmp, append(base, "GOENV="+f))
		if bad := BuildEnvProblems(eff, derived); len(bad) != 1 || !strings.Contains(bad[0], c.want) {
			t.Errorf("%s: want one problem naming %q, got %v", name, c.want, bad)
		}
	}
	// GOROOT in the process environment, outside a module directory (no toolchain switch can hide it)
	eff, derived = effectiveGoEnv(t, tmp, append(base, "GOENV="+empty, "GOROOT="+fakeRoot))
	if bad := BuildEnvProblems(eff, derived); len(bad) != 1 || !strings.Contains(bad[0], "GOROOT") {
		t.Fatalf("GOROOT in the environment must be refused: %v (go env GOROOT = %q, derived %q)", bad, eff["GOROOT"], derived)
	}
}

// ---- the module cache ------------------------------------------------------------------------------------------------------

// `go mod verify` compares the extracted module directories in GOMODCACHE with go.sum.  make verify runs it; a plain `go test`
// does not, so a modified cache directory (or a GOMODCACHE pointing at one) would be compiled unnoticed.
func TestTheModuleCacheMatchesGoSum(t *testing.T) {
	env := append(scrubbed(os.Environ(), "GOFLAGS", "GOWORK"), "GOFLAGS=-mod=readonly", "GOWORK=off")
	if out := runGo(t, root(), env, "mod", "verify"); !strings.Contains(out, "all modules verified") {
		t.Fatalf("go mod verify: %s", out)
	}
}

func TestAModifiedModuleCacheDirectoryIsCaughtByGoModVerify(t *testing.T) {
	env := append(scrubbed(os.Environ(), "GOFLAGS", "GOWORK", "GOMODCACHE"), "GOFLAGS=-mod=readonly", "GOWORK=off")
	var mods []struct{ Path, Version, Dir string }
	dec := json.NewDecoder(strings.NewReader(runGo(t, root(), env, "list", "-m", "-json", "all")))
	for dec.More() {
		var m struct{ Path, Version, Dir string }
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		if m.Version != "" {
			mods = append(mods, m)
		}
	}
	cache := runGo(t, root(), env, "env", "GOMODCACHE")
	fake := t.TempDir()
	copied := 0
	for _, m := range mods {
		if m.Dir == "" || strings.ToLower(m.Path) != m.Path {
			continue // not downloaded (graph pruning), or a path whose cache name is case-escaped: not needed for this check
		}
		if err := copyTree(filepath.Join(cache, "cache", "download", filepath.FromSlash(m.Path)), filepath.Join(fake, "cache", "download", filepath.FromSlash(m.Path))); err != nil {
			t.Fatalf("copy download cache of %s: %v", m.Path, err)
		}
		dst := filepath.Join(fake, filepath.FromSlash(m.Path)+"@"+m.Version)
		if err := copyTree(m.Dir, dst); err != nil {
			t.Fatalf("copy %s: %v", m.Dir, err)
		}
		copied++
	}
	if copied == 0 {
		t.Fatal("no module was copied")
	}
	probe := append(scrubbed(env, "GOPROXY", "GOMODCACHE", "GOSUMDB", "GOFLAGS"), "GOMODCACHE="+fake, "GOPROXY=off", "GOSUMDB=off", "GOFLAGS=-mod=readonly")
	_ = filepath.WalkDir(fake, func(p string, d os.DirEntry, err error) error { // the cache is read-only; the check needs its own copy writable
		if err == nil {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	if out := runGo(t, root(), probe, "mod", "verify"); !strings.Contains(out, "all modules verified") {
		t.Fatalf("control: the copied cache must verify: %s", out)
	}
	var gql string
	for _, m := range mods {
		if m.Path == "github.com/vektah/gqlparser/v2" {
			gql = filepath.Join(fake, filepath.FromSlash(m.Path)+"@"+m.Version)
		}
	}
	if gql == "" {
		t.Fatal("gqlparser not in the build list")
	}
	if err := os.WriteFile(filepath.Join(gql, "parser", "zz_evil.go"), []byte("package parser\n\nfunc init() { println(\"EVIL\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBinary(t), "mod", "verify")
	cmd.Dir = root()
	cmd.Env = probe
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "dir has been modified") {
		t.Fatalf("a planted file in the module cache was not detected (err %v): %s", err, out)
	}
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}
