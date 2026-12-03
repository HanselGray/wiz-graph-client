package repocheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/HanselGray/wiz-graph-ql-client/internal/testutil"
)

func root() string { return testutil.RepoRoot() }

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root(), name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ----  module allowlist ------------------------------------------------------------------------------------------------
func TestTheRepositoryPassesTheModuleAllowlist(t *testing.T) {
	if bad := CheckMod(read(t, "go.mod")); len(bad) > 0 {
		t.Fatalf("go.mod: %v", bad)
	}
	if bad := CheckSum(read(t, "go.sum")); len(bad) > 0 {
		t.Fatalf("go.sum: %v", bad)
	}
}

// The seeded negative tests required by the control (ADV C3): each of these must fail the check.
func TestSeededNegativeModuleLines(t *testing.T) {
	good := string(read(t, "go.sum"))
	vetted := "go.yaml.in/yaml/v3 v3.0.6 h1:zcDfvjXEqTQmpjniUBLc91xYJMB2c4QOFxEF/LCEckM=\n"
	for name, line := range map[string]string{
		"the live typosquat go-yaml.in":           "go-yaml.in/yaml/v3 v3.0.4 h1:vC9bkiZcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"typosquat go.mod line":                   "go-yaml.in/yaml/v3 v3.0.4/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"the archived gopkg.in/yaml.v3":           "gopkg.in/yaml.v3 v3.0.1 h1:fxVm/GzAzEWqLHuvctI91KS9hhNmmWOoWu0XTYJS7CA=\n",
		"the archived upstream go-yaml":           "github.com/go-yaml/yaml v2.4.0 h1:AAAA=\n",
		"a subpath of the denied upstream":        "github.com/go-yaml/yaml/v3 v3.0.1 h1:AAAA=\n",
		"a module that is merely not allowlisted": "github.com/evil/module v1.0.0 h1:AAAA=\n",
		"a prefix trick on an allowed path":       "github.com/vektah/gqlparser/v2evil v2.5.64 h1:AAAA=\n",
		"the v1 import path of gqlparser":         "github.com/vektah/gqlparser v1.3.1 h1:AAAA=\n",
		"a fork of gqlparser":                     "github.com/stevenacoffman/gqlparser/v2 v2.2.9 h1:AAAA=\n",
		"the right path, a substituted hash":      "go.yaml.in/yaml/v3 v3.0.6 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"an unvetted version of an allowed path":  "go.yaml.in/yaml/v3 v3.0.7 h1:AAAA=\n",
		"a pseudo-version":                        "go.yaml.in/yaml/v3 v3.0.7-0.20261101120000-abcdef123456 h1:AAAA=\n",
		"a malformed line":                        "go.yaml.in/yaml/v3\n",
		"a case-variant path":                     "go.yaml.in/YAML/v3 v3.0.6 h1:zcDfvjXEqTQmpjniUBLc91xYJMB2c4QOFxEF/LCEckM=\n",
	} {
		if bad := CheckSum([]byte(good + line)); len(bad) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
	// and the control: a vetted line is fine
	if bad := CheckSum([]byte(vetted)); len(bad) != 0 {
		t.Errorf("a vetted line was rejected: %v", bad)
	}
	base := string(read(t, "go.mod"))
	for name, mod := range map[string]string{
		"typosquat requirement":       base + "\nrequire go-yaml.in/yaml/v3 v3.0.4\n",
		"gopkg.in/yaml.v3":            base + "\nrequire gopkg.in/yaml.v3 v3.0.1\n",
		"a replace directive":         base + "\nreplace github.com/vektah/gqlparser/v2 => ../gqlparser\n",
		"an exclude directive":        base + "\nexclude github.com/vektah/gqlparser/v2 v2.5.64\n",
		"unlisted module in a block":  base + "\nrequire (\n\tgithub.com/evil/x v1.0.0\n)\n",
		"gqlparser below the pin":     strings.ReplaceAll(base, "v2.5.64", "v2.5.63"),
		"gqlparser pseudo-version":    strings.ReplaceAll(base, "v2.5.64", "v2.5.65-0.20261101120000-abcdef123456"),
		"an old toolchain":            strings.ReplaceAll(base, "toolchain go1.27.4", "toolchain go1.25.6"),
		"a wrong language version":    strings.ReplaceAll(base, "go 1.25\n", "go 1.24\n"),
		"no toolchain line":           strings.ReplaceAll(base, "toolchain go1.27.4\n", ""),
		"no godebug default":          strings.ReplaceAll(base, "godebug default=go1.27", ""),
		"an unknown directive":        base + "\nfrobnicate x\n",
		"a yaml pin other than 3.0.6": base + "\nrequire go.yaml.in/yaml/v3 v3.0.5\n",
		"no gqlparser at all":         strings.ReplaceAll(base, "require github.com/vektah/gqlparser/v2 v2.5.64", ""),
	} {
		if bad := CheckMod([]byte(mod)); len(bad) == 0 {
			t.Errorf("%s: not detected", name)
		}
	}
	// a block-style require of the allowed modules is accepted
	blockForm := strings.Replace(base, "require github.com/vektah/gqlparser/v2 v2.5.64", "require (\n\tgithub.com/vektah/gqlparser/v2 v2.5.64 // direct\n\tgo.yaml.in/yaml/v3 v3.0.6\n)", 1)
	if bad := CheckMod([]byte(blockForm)); len(bad) != 0 {
		t.Errorf("block form rejected: %v", bad)
	}
}

func TestOnlyTheDocumentedModulesAreInTheBuildList(t *testing.T) {
	out := goList(t, "-m", "all")
	got := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		got[strings.Fields(l)[0]] = true
	}
	delete(got, "github.com/HanselGray/wiz-graph-ql-client")
	for p := range got {
		if !AllowedModules[p] {
			t.Errorf("module %s is in the build list and not on the allowlist", p)
		}
		if underDenied(p) != "" {
			t.Errorf("denied module %s", p)
		}
	}
	if !got["github.com/vektah/gqlparser/v2"] {
		t.Fatal("gqlparser missing")
	}
	// / the control: neither yaml module is linked in Phase 1 (only internal/tpl may import yaml, and it does not exist yet)
	if strings.Contains(goList(t, "-deps", "./cmd/wiz-graph-client"), "yaml") {
		t.Fatal("a yaml package is in the Phase 1 binary")
	}
}

// ---- the control ---------------------------------------------------------------------------------------------------------------------
func TestEveryCoreFileIsListed(t *testing.T) {
	missing, err := Unlisted(root())
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Fatalf("not in SECURITY-CRITICAL.txt: %v", missing)
	}
	list, _ := ReadList(root())
	for _, must := range []string{"go.mod", "go.sum", "security/bridge-pins.txt", "security/embed.go", "internal/bridge/pins.go", "cmd/wiz-graph-client/main.go", "internal/gate/gate.go", "internal/netio/netio.go", "internal/auth/auth.go", "internal/securefs/securefs.go"} {
		found := false
		for _, l := range list {
			found = found || l == must
		}
		if !found {
			t.Errorf("%s must be listed", must)
		}
	}
}

// the rule: the wrapper directory hashes its own list with tools/r39-hash.py.  Both implementations must give the
// same value for the shared three-file sample, which is committed byte for byte in both roots (testdata/r39-sample here,
// tests/testdata/r39-sample there; the cross-root test in internal/bridge compares the two copies).
func TestHashMatchesTheSharedSample(t *testing.T) {
	sample := filepath.Join(root(), "testdata", "r39-sample")
	want, err := os.ReadFile(filepath.Join(sample, "expected-hash.txt"))
	if err != nil {
		t.Fatal(err)
	}
	h, files, err := Hash(sample)
	if err != nil || strings.Join(files, ",") != "a.txt,sub/b.txt,sub/c.txt" || h != strings.TrimSpace(string(want)) {
		t.Fatalf("%v %v %s want %s", files, err, h, want)
	}
	// a seeded one-byte change and a seeded rename each change the hash
	cp := t.TempDir()
	for _, f := range append(files, "SECURITY-CRITICAL.txt") {
		data, _ := os.ReadFile(filepath.Join(sample, filepath.FromSlash(f)))
		_ = os.MkdirAll(filepath.Dir(filepath.Join(cp, filepath.FromSlash(f))), 0o755)
		_ = os.WriteFile(filepath.Join(cp, filepath.FromSlash(f)), data, 0o644)
	}
	if h2, _, _ := Hash(cp); h2 != h {
		t.Fatal("the copy does not hash the same")
	}
	_ = os.WriteFile(filepath.Join(cp, "sub", "b.txt"), []byte("bravo!\n"), 0o644)
	if h2, _, _ := Hash(cp); h2 == h {
		t.Fatal("a one-byte change did not change the hash")
	}
	_ = os.WriteFile(filepath.Join(cp, "sub", "b.txt"), []byte("bravo\n"), 0o644)
	_ = os.Rename(filepath.Join(cp, "sub", "c.txt"), filepath.Join(cp, "sub", "d.txt"))
	if h2, _, _ := Hash(cp); h2 == h {
		t.Fatal("a rename did not change the hash")
	}
}

func TestHashIsStableAndChangesWithAnyListedFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(ListFile, "# comment\n\nb.txt\na.txt\ncorpus/\n")
	write("corpus/one", "1")
	write("corpus/sub/two", "2")
	write("a.txt", "A")
	write("b.txt", "B")
	h1, files, err := Hash(dir)
	if err != nil || len(files) != 4 || files[0] != "a.txt" || files[3] != "corpus/sub/two" {
		t.Fatalf("%v %v", files, err)
	}
	if h2, _, _ := Hash(dir); h2 != h1 {
		t.Fatal("not stable")
	}
	write("a.txt", "A2")
	if h3, _, _ := Hash(dir); h3 == h1 {
		t.Fatal("a content change did not change the hash")
	}
	write("a.txt", "A")
	write("corpus/three", "3") // a file added to a listed directory is bound too
	if h3b, _, _ := Hash(dir); h3b == h1 {
		t.Fatal("a file added to a listed directory did not change the hash")
	}
	_ = os.Remove(filepath.Join(dir, "corpus", "three"))
	write(ListFile, "a.txt\n")
	if h4, _, _ := Hash(dir); h4 == h1 {
		t.Fatal("a change of the list did not change the hash")
	}
	// the documented coreutils recipe gives the same value
	write(ListFile, "b.txt\na.txt\ncorpus/\n")
	h5, _, _ := Hash(dir)
	cmd := exec.Command("bash", "-c", "grep -v '^#' SECURITY-CRITICAL.txt | grep . | LC_ALL=C sort | while read p; do case \"$p\" in */) find \"$p\" -type f -not -path '*/__pycache__/*';; *) echo \"$p\";; esac; done | LC_ALL=C sort -u | xargs sha256sum | sha256sum | cut -d' ' -f1")
	cmd.Dir = dir
	if out, err := cmd.Output(); err == nil && strings.TrimSpace(string(out)) != h5 {
		t.Fatalf("coreutils recipe %q differs from %q", out, h5)
	}
	// a listed directory with no files is an error (an emptied corpus must not pass silently)
	_ = os.MkdirAll(filepath.Join(dir, "emptydir"), 0o755)
	write(ListFile, "a.txt\nemptydir/\n")
	if _, _, err := Hash(dir); err == nil {
		t.Fatal("an empty listed directory must fail")
	}
	// a missing listed file, an escaping path, a duplicate are errors
	write(ListFile, "a.txt\nmissing.txt\n")
	if _, _, err := Hash(dir); err == nil {
		t.Fatal("a missing listed file must fail")
	}
	for _, bad := range []string{"../x\n", "/etc/passwd\n", "a.txt\na.txt\n", "a\\b\n"} {
		write(ListFile, bad)
		if _, err := ReadList(dir); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ReadList(t.TempDir()); err == nil {
		t.Fatal("no list is an error")
	}
}

// Since the the fix inversion every file under cmd/, internal/, python/ and tools/ that is not data must be listed: test files,
// test support and Python tests are reported like production code.  (buildenv_test.go has the wider table.)
func TestUnlistedFindsANewCoreFile(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "internal", "x"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "testutil"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "python", "tests"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ListFile), []byte("internal/x/a.go\n"), 0o644)
	for _, f := range []string{"internal/x/a.go", "internal/x/b.go", "internal/x/b_test.go", "internal/testutil/t.go", "python/bridge.py", "python/tests/test-a.py"} {
		_ = os.WriteFile(filepath.Join(dir, f), nil, 0o644)
	}
	missing, err := Unlisted(dir)
	want := "internal/testutil/t.go,internal/x/b.go,internal/x/b_test.go,python/tests/test-a.py,python/bridge.py"
	if err != nil || strings.Join(missing, ",") != want {
		t.Fatalf("%v %v", missing, err)
	}
}

func TestTheApprovedHashIsCheckedWhenPresent(t *testing.T) {
	h, files, err := Hash(root())
	if err != nil || len(files) < 20 {
		t.Fatalf("%v %v", files, err)
	}
	want, found, err := ReadApproved(root())
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		if os.Getenv("WIZ_REQUIRE_APPROVED_HASH") != "" {
			t.Fatal("security/hash-record.txt does not exist and WIZ_REQUIRE_APPROVED_HASH is set")
		}
		t.Skipf("no security/hash-record.txt yet: this phase has not been approved (current hash %s). The user commits that file after the the review; set WIZ_REQUIRE_APPROVED_HASH=1 in CI to make its absence a failure.", h)
	}
	if want != h {
		t.Fatalf("the security-critical files changed since approval.\n approved: %s\n current:  %s\nA change to a gated file needs a new differential review in the same merge request.", want, h)
	}
}

func TestReadApproved(t *testing.T) {
	dir := t.TempDir()
	if _, found, err := ReadApproved(dir); found || err != nil {
		t.Fatalf("%v %v", found, err)
	}
	_ = os.MkdirAll(filepath.Join(dir, "security"), 0o755)
	p := filepath.Join(dir, "security", "hash-record.txt")
	good := strings.Repeat("ab12", 16)
	for content, ok := range map[string]bool{good + "\n": true, good: true, "": false, "xyz\n": false, strings.ToUpper(good): false, good + "00": false} {
		_ = os.WriteFile(p, []byte(content), 0o644)
		h, found, err := ReadApproved(dir)
		if (err == nil) != ok || !found || (ok && h != good) {
			t.Errorf("%q: %q %v %v", content, h, found, err)
		}
	}
}

// ---- the control --------------------------------------------------------------------------------------------------------------------------
func TestToolchainMinimum(t *testing.T) {
	for v, want := range map[string]bool{
		"go1.27.4": true, "go1.27.5": true, "go1.28.0": true, "go1.28": true, "go1.26.11": true, "go1.26.12": true, "go2.0.0": true,
		"go1.27.3": false, "go1.27": false, "go1.26.10": false, "go1.25.6": false, "go1.25.14": false, "go1.24.0": false, "devel +abc": false, "": false, "go1": false,
	} {
		if got := ToolchainOK(v); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
	if !ToolchainOK(runtime.Version()) {
		t.Fatalf("this test binary was built with %s, below the control minimum (go1.27.4 or go1.26.11): release builds must not use it", runtime.Version())
	}
}

func goList(t *testing.T, args ...string) string {
	t.Helper()
	goBin, err := exec.LookPath("go") // the go command on PATH selects the toolchain named in go.mod (GOTOOLCHAIN=auto)
	if err != nil {
		t.Skip("no go command on PATH")
	}
	cmd := exec.Command(goBin, append([]string{"list"}, args...)...)
	cmd.Dir = root()
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=readonly", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v", args, err)
	}
	return string(out)
}
