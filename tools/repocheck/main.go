// Command repocheck runs the repository-level controls from the command line (CI, Makefile): the module-path allowlist
// of the control, the security-critical hash of the control, and the hash-record comparison.
//
//	go run ./tools/repocheck modules   fails on any go.mod or go.sum line outside the allowlist (exit 1)
//	go run ./tools/repocheck toolchain <go version>  fails below go1.27.4 / go1.26.11
//	go run ./tools/repocheck tree      fails on go.work, go.work.sum or a vendor/ directory anywhere in the repository, on any
//	                                   file the control hash does not bind under cmd/, internal/ or tools/, and on any
//	                                   buildable file (.go .s .syso .c ...) elsewhere that is not listed (exit 1; the fix, the fix, the fix)
//	go run ./tools/repocheck release-pin       fails unless security/release-image.txt names the release image by digest on our mirror,
//	                                   with one exact Go that meets the control and equals the go.mod toolchain line (exit 1)
//	go run ./tools/repocheck release-manifest  fails unless security/release-manifest.txt (when it exists) parses, agrees with the pin
//	                                   and carries the control hash of this tree (exit 1; 3 when no manifest has been built yet)
//	go run ./tools/repocheck bridge-pins <absolute wrapper dir>        prints the four lines of security/bridge-pins.txt for that directory
//	                                   (the control file checks apply; `make bridge-pins` writes them)
//	go run ./tools/repocheck bridge-pins-check <absolute wrapper dir>  fails unless security/bridge-pins.txt of the repository in the current
//	                                   directory equals what the wrapper directory hashes to (exit 1; the fixture pin included)
//	go run ./tools/repocheck hash      prints the security-critical hash and the files it covers
//	go run ./tools/repocheck approved  compares it with security/hash-record.txt (exit 1 on mismatch, 3 when none yet)
//
// Read-only.  It writes nothing, and in particular never creates security/hash-record.txt: that file is committed by
// the user after review.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/HanselGray/wiz-graph-ql-client/internal/bridge"
	"github.com/HanselGray/wiz-graph-ql-client/internal/repocheck"
)

func root() string {
	if len(os.Args) > 2 && os.Args[1] != "toolchain" && os.Args[1] != "bridge-pins" && os.Args[1] != "bridge-pins-check" {
		return os.Args[2]
	}
	wd, _ := os.Getwd()
	return wd
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: repocheck <modules|tree|toolchain|release-pin|release-manifest|bridge-pins|bridge-pins-check|hash|approved> [repo root | wrapper dir]")
		os.Exit(2)
	}
	r := root()
	switch os.Args[1] {
	case "modules":
		mod, err1 := repocheck.ReadRepoFile(r, "go.mod")
		sum, err2 := repocheck.ReadRepoFile(r, "go.sum")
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
	case "tree":
		subst, err1 := repocheck.SubstitutionFiles(r)
		unlisted, err2 := repocheck.Unlisted(r)
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "cannot scan the repository:", err1, err2)
			os.Exit(2)
		}
		for _, f := range subst {
			fmt.Println("VIOLATION:", f, "makes the go command compile other source than go.mod and go.sum describe; remove it")
		}
		for _, f := range unlisted {
			fmt.Println("VIOLATION:", f, "is not covered by the control hash (add it to SECURITY-CRITICAL.txt, or remove it)")
		}
		if len(subst)+len(unlisted) > 0 {
			os.Exit(1)
		}
		fmt.Println("repository tree: no workspace file, no vendor directory, every non-data file bound by the hash")
	case "toolchain":
		if len(os.Args) < 3 || !repocheck.ToolchainOK(os.Args[2]) {
			fmt.Fprintln(os.Stderr, "the Go toolchain must be go1.27.4 or later (or go1.26.11 or later), not", os.Args[len(os.Args)-1])
			os.Exit(1)
		}
		fmt.Println("toolchain ok:", os.Args[2])
	case "release-pin":
		pin, err1 := repocheck.ReadRepoFile(r, repocheck.ReleasePinFile)
		mod, err2 := repocheck.ReadRepoFile(r, "go.mod")
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "cannot read", repocheck.ReleasePinFile, "or go.mod:", err1, err2)
			os.Exit(2)
		}
		kv, bad := repocheck.CheckReleasePin(pin, mod)
		for _, b := range bad {
			fmt.Println("VIOLATION:", repocheck.ReleasePinFile+":", b)
		}
		if len(bad) > 0 {
			os.Exit(1)
		}
		fmt.Println("release image pin: ok", kv["image"], kv["go-version"])
	case "release-manifest":
		pinData, err1 := repocheck.ReadRepoFile(r, repocheck.ReleasePinFile)
		mod, err2 := repocheck.ReadRepoFile(r, "go.mod")
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "cannot read", repocheck.ReleasePinFile, "or go.mod:", err1, err2)
			os.Exit(2)
		}
		pin, badPin := repocheck.CheckReleasePin(pinData, mod)
		if len(badPin) > 0 {
			for _, b := range badPin {
				fmt.Println("VIOLATION:", repocheck.ReleasePinFile+":", b)
			}
			os.Exit(1)
		}
		data, err := repocheck.ReadRepoFile(r, repocheck.ReleaseManifestFile)
		if errors.Is(err, fs.ErrNotExist) {
			fmt.Println("no release manifest yet (make release writes", repocheck.ReleaseManifestFile+")")
			os.Exit(3)
		}
		h, _, err3 := repocheck.Hash(r)
		if err != nil || err3 != nil {
			fmt.Fprintln(os.Stderr, "cannot read the manifest or hash the tree:", err, err3)
			os.Exit(2)
		}
		kv, bad := repocheck.CheckReleaseManifest(data, pin, h)
		for _, b := range bad {
			fmt.Println("VIOLATION:", repocheck.ReleaseManifestFile+":", b)
		}
		if len(bad) > 0 {
			os.Exit(1)
		}
		fmt.Println("release manifest: ok, commit", kv["commit"], "binary sha256", kv["binary-sha256"])
	case "bridge-pins", "bridge-pins-check":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: repocheck", os.Args[1], "<absolute path of the wrapper directory>")
			os.Exit(2)
		}
		want, err := bridge.ComputePins(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if os.Args[1] == "bridge-pins" {
			if _, err := os.Stdout.Write(want); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			break
		}
		have, err := repocheck.ReadRepoFile(r, "security/bridge-pins.txt")
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot read security/bridge-pins.txt:", err)
			os.Exit(2)
		}
		if string(have) != string(want) {
			fmt.Println("VIOLATION: security/bridge-pins.txt does not equal the wrapper directory; run `make bridge-pins`, commit, and rebuild the release")
			fmt.Print("  committed:\n" + indent(string(have)) + "  directory:\n" + indent(string(want)))
			os.Exit(1)
		}
		fmt.Println("bridge pins: ok, security/bridge-pins.txt equals", os.Args[2])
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

func indent(s string) string {
	out := ""
	for _, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		out += "    " + l + "\n"
	}
	return out
}
