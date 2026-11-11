// Command repocheck runs the repository-level controls from the command line (CI, Makefile): the module-path allowlist
// of the control, the security-critical hash of the control, and the hash-record comparison.
//
//	go run ./tools/repocheck modules   fails on any go.mod or go.sum line outside the allowlist (exit 1)
//	go run ./tools/repocheck toolchain <go version>  fails below go1.27.4 / go1.26.11
//	go run ./tools/repocheck hash      prints the security-critical hash and the files it covers
//	go run ./tools/repocheck approved  compares it with security/hash-record.txt (exit 1 on mismatch, 3 when none yet)
//
// Read-only.  It writes nothing, and in particular never creates security/hash-record.txt: that file is committed by
// the user after review.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/HanselGray/wiz-graph-ql-client/internal/repocheck"
)

func root() string {
	if len(os.Args) > 2 && os.Args[1] != "toolchain" {
		return os.Args[2]
	}
	wd, _ := os.Getwd()
	return wd
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: repocheck <modules|hash|approved> [repo root]")
		os.Exit(2)
	}
	r := root()
	switch os.Args[1] {
	case "modules":
		mod, err1 := os.ReadFile(filepath.Join(r, "go.mod"))
		sum, err2 := os.ReadFile(filepath.Join(r, "go.sum"))
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "cannot read go.mod or go.sum")
			os.Exit(2)
		}
		bad := append(repocheck.CheckMod(mod), repocheck.CheckSum(sum)...)
		for _, b := range bad {
			fmt.Println("VIOLATION:", b)
		}
		if len(bad) > 0 {
			os.Exit(1)
		}
		fmt.Println("module allowlist: ok")
	case "toolchain":
		if len(os.Args) < 3 || !repocheck.ToolchainOK(os.Args[2]) {
			fmt.Fprintln(os.Stderr, "the Go toolchain must be go1.27.4 or later (or go1.26.11 or later), not", os.Args[len(os.Args)-1])
			os.Exit(1)
		}
		fmt.Println("toolchain ok:", os.Args[2])
	case "hash":
		h, files, err := repocheck.Hash(r)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for _, f := range files {
			fmt.Println("  " + f)
		}
		fmt.Println(h)
	case "approved":
		h, _, err := repocheck.Hash(r)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		want, found, err := repocheck.ReadApproved(r)
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		case !found:
			fmt.Println("no approved hash yet (security/hash-record.txt is committed by the user after review); current hash", h)
			os.Exit(3)
		case want != h:
			fmt.Println("MISMATCH: approved", want, "current", h, "- a change to a security-critical file needs a new review")
			os.Exit(1)
		}
		fmt.Println("approved hash matches:", h)
	default:
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(2)
	}
}
