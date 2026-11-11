package repocheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// the review the fix: the build-environment guard must fire.  scripts/guard-selftest.sh builds hostile environments (shell
// variables and GOENV files like the ones `go env -w` writes) and asserts that `make guard` refuses each of them, that
// a clean environment passes, and that GOPROXY is pinned.
func TestTheBuildGuardFiresOnAHostileEnvironment(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command on PATH")
	}
	cmd := exec.Command("bash", filepath.Join(root(), "scripts", "guard-selftest.sh"))
	cmd.Dir = root()
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard self-test failed: %v\n%s", err, out)
	}
	for _, want := range []string{"refused: GOENV: GOSUMDB=off", "refused: GOENV: GONOSUMDB=*", "refused: GOENV: GOINSECURE=*", "passes: clean environment", "all cases behave"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("self-test output lacks %q:\n%s", want, out)
		}
	}
}

func TestMakefileHasNoDeadGuard(t *testing.T) {
	mk := string(read(t, "Makefile"))
	if strings.Contains(mk, "unexport GONOSUMDB") {
		t.Fatal("the Makefile unexports the variables the guard tests")
	}
	for _, need := range []string{"scripts/guard.sh", "export GOPROXY     := https://proxy.golang.org"} {
		if !strings.Contains(mk, need) {
			t.Errorf("Makefile lacks %q", need)
		}
	}
}
