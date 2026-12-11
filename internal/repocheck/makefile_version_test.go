// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A git tag name may hold a double quote, a semicolon and ${IFS}.  `make build` put the version into the double-quoted -ldflags text of
// its recipe, so a tag such as v1";touch${IFS}x;echo${IFS}" became commands in the shell.  The version must reach the shell only as the
// value of an exported variable, and only from a safe character set.
func TestMakeBuildDoesNotTurnAGitTagIntoShellText(t *testing.T) {
	for _, tool := range []string{"make", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool, "is not installed")
		}
	}
	mk, err := os.ReadFile(filepath.Join(root(), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), mk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "print.mk"), []byte("print-version:\n\t@printf '%s\\n' \"$$VERSION\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}
	run("git", "init", "-q")
	run("git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
	run("git", "tag", `v1";touch${IFS}injected;echo${IFS}"`)

	plan := run("make", "-n", "build")
	if strings.Contains(plan, "touch") || strings.Contains(plan, "injected") || !strings.Contains(plan, `Version=$VERSION"`) {
		t.Fatalf("the recipe still carries tag text:\n%s", plan)
	}
	got := strings.TrimSpace(run("make", "-s", "-f", "Makefile", "-f", "print.mk", "print-version"))
	if got == "" || strings.Trim(got, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-") != "" {
		t.Fatalf("VERSION holds characters outside the safe set: %q", got)
	}
	// a VERSION on the make command line (the release build passes the commit) still wins
	if got := strings.TrimSpace(run("make", "-s", "-f", "Makefile", "-f", "print.mk", "print-version", "VERSION=0123456789ab")); got != "0123456789ab" {
		t.Fatalf("%q", got)
	}
}
