// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The build-environment guard must fire.  scripts/guard-selftest.sh builds hostile environments (shell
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
	for _, want := range []string{"refused: GOENV: GOSUMDB=off", "refused: GOENV: GONOSUMDB=*", "refused: GOENV: GOINSECURE=*", "passes: clean environment", "all cases behave",
		// and its follow-up: each of these substituted code with a green guard before
		"refused: env: GOWORK=<file>", "refused: go.work in the repository root", "refused: go.work in a parent directory",
		"refused: env: GOROOT=<other tree>", "refused: env: GOCACHEPROG", "refused: env: GOEXPERIMENT", "refused: env: GO111MODULE=off",
		"refused: env: GOTOOLCHAIN=go1.27.5+path", "refused: GOENV: GOFLAGS=-overlay", "refused: GOENV: GOFLAGS=-toolexec",
		"passes: repository copy without go.work"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("self-test output lacks %q:\n%s", want, out)
		}
	}
}

// The self-test used to fail when GOSUMDB (or any setting it seeds through a GOENV file) was exported in the caller's shell,
// because the exported value outranks the GOENV file.  It now unsets everything the guard reads; this test exports hostile values
// and the self-test must still behave.
func TestTheBuildGuardSelfTestIsHermeticAgainstExportedGoSettings(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command on PATH")
	}
	cmd := exec.Command("bash", filepath.Join(root(), "scripts", "guard-selftest.sh"))
	cmd.Dir = root()
	cmd.Env = append(scrubbed(os.Environ(), "GOSUMDB", "GONOSUMDB", "GOINSECURE", "GOPROXY", "GOFLAGS", "GOWORK", "GOPRIVATE", "GONOPROXY"),
		"GOSUMDB=off", "GONOSUMDB=*", "GOINSECURE=*", "GOPROXY=direct", "GOFLAGS=-insecure", "GOWORK=/nonexistent/go.work", "GONOPROXY=*", "GOPRIVATE=example.invalid/*")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "all cases behave") {
		t.Fatalf("the guard self-test depends on the caller's exported Go settings: %v\n%s", err, out)
	}
}

func TestMakefileHasNoDeadGuard(t *testing.T) {
	mk := string(read(t, "Makefile"))
	if strings.Contains(mk, "unexport GONOSUMDB") {
		t.Fatal("the Makefile unexports the variables the guard tests")
	}
	for _, need := range []string{"scripts/guard.sh", "export GOPROXY     := https://proxy.golang.org",
		"export GOWORK      := off", "GUARD_ORIG_GOWORK='$(ORIG_GOWORK)'", "ORIG_GOWORK  := $(GOWORK)"} {
		if !strings.Contains(mk, need) {
			t.Errorf("Makefile lacks %q", need)
		}
	}
}
