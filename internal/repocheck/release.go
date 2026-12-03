package repocheck

import (
	"fmt"
	"regexp"
	"strings"
)

// Release build controls.  The release build runs in a Chainguard Go image that is pinned by digest in
// security/release-image.txt; the build writes security/release-manifest.txt.  Nothing here runs a container.  `go run
// ./tools/repocheck release-pin` is part of `make verify`; `release-manifest` is part of `make release-check`.

// ReleasePinFile and ReleaseManifestFile are the repository-relative names of the two release records.
const (
	ReleasePinFile      = "security/release-image.txt"
	ReleaseManifestFile = "security/release-manifest.txt"
)

// ReleaseRegistry is the only registry a release image may come from: our own mirror.  The image reaches it through the
// aggregated Chainguard remotes, and the digest is what is trusted, never the name.
const ReleaseRegistry = "registry.example.com/"

var (
	digestRe       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hex64Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitRe       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	releaseImageRe = regexp.MustCompile(`^mirror\.example\.tech/[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`)
	goExactRe      = regexp.MustCompile(`^go1\.[0-9]+\.[0-9]+$`)
	platformRe     = regexp.MustCompile(`^(linux|darwin)/(amd64|arm64)$`)
	sizeRe         = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// pinKeys and manifestKeys are the complete key sets; any other key is refused, so a record cannot grow a build time, a host
// name or a user name (reproducible builds carry none of them).
var pinKeys = []string{"image", "platform", "go-version", "index-digest", "config-digest", "source-tag"}

var manifestKeys = []string{"manifest-version", "module", "commit", "version", "target", "image", "image-platform", "go-version",
	"wrapper-r39-hash", "wrapper-state-at-build", "go-env", "build-command", "r39-hash", "go-sum-sha256", "vcs-modified", "binary", "binary-sha256", "binary-size"}

// parseKV reads "key: value" lines ('#' comments and blank lines skipped) against a closed key set.  Every key must appear
// exactly once.
func parseKV(data []byte, keys []string) (map[string]string, []string) {
	allowed := map[string]bool{}
	for _, k := range keys {
		allowed[k] = true
	}
	kv := map[string]string{}
	var bad []string
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ": ")
		switch {
		case !ok || k == "" || v == "" || v != strings.TrimSpace(v) || k != strings.TrimSpace(k):
			bad = append(bad, fmt.Sprintf("line %d is not \"key: value\"", i+1))
		case !allowed[k]:
			bad = append(bad, fmt.Sprintf("line %d: key %q is not allowed", i+1, k))
		default:
			if _, dup := kv[k]; dup {
				bad = append(bad, fmt.Sprintf("line %d: key %q appears twice", i+1, k))
			}
			kv[k] = v
		}
	}
	for _, k := range keys {
		if _, ok := kv[k]; !ok {
			bad = append(bad, "key "+k+" is missing")
		}
	}
	return kv, bad
}

// CheckReleasePin validates security/release-image.txt against go.mod: the image is named by digest only (no tag, no
// latest), it is on our mirror, its Go is one exact version that meets the control minimum and equals the go.mod toolchain line.
func CheckReleasePin(pin, goMod []byte) (map[string]string, []string) {
	kv, bad := parseKV(pin, pinKeys)
	if v, ok := kv["image"]; ok && !releaseImageRe.MatchString(v) {
		bad = append(bad, "image must be <registry.example.com>/<repository>/<name>@sha256:<64 hex>, with no tag; got "+v)
	}
	if v, ok := kv["platform"]; ok && !platformRe.MatchString(v) {
		bad = append(bad, "platform is not one of linux/amd64, linux/arm64, darwin/amd64, darwin/arm64: "+v)
	}
	if v, ok := kv["platform"]; ok && strings.HasPrefix(v, "darwin/") {
		bad = append(bad, "platform: a Chainguard Go container runs Linux; darwin is a build target, not an image platform")
	}
	gv, hasGo := kv["go-version"]
	if hasGo {
		switch {
		case !goExactRe.MatchString(gv):
			bad = append(bad, "go-version must be one exact version such as go1.27.4; got "+gv)
		case !ToolchainOK(gv):
			bad = append(bad, "go-version "+gv+" is below the control minimum (go1.27.4, or go1.26.11)")
		}
	}
	for _, k := range []string{"index-digest", "config-digest"} {
		if v, ok := kv[k]; ok && !digestRe.MatchString(v) {
			bad = append(bad, k+" is not sha256:<64 hex>: "+v)
		}
	}
	if v, ok := kv["image"]; ok {
		if i := strings.Index(v, "@"); i < 0 {
			bad = append(bad, "image has no @sha256 digest; a release image is never named by tag")
		} else if strings.Contains(v[:i], ":") {
			bad = append(bad, "image carries a tag before the digest; a tag is mutable and must not appear")
		}
	}
	if hasGo {
		var tc string
		for _, l := range strings.Split(string(goMod), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[0] == "toolchain" {
				tc = f[1]
			}
		}
		if tc != gv {
			bad = append(bad, fmt.Sprintf("go-version %s must equal the toolchain line of go.mod (%q); the release image and the module must agree on one Go", gv, tc))
		}
	}
	return kv, bad
}

// CheckReleaseManifest validates security/release-manifest.txt against the pin.  currentHash, when not empty, is the control hash of
// the tree being checked: the manifest then has to describe this tree's security-critical files.
func CheckReleaseManifest(manifest []byte, pin map[string]string, currentHash string) (map[string]string, []string) {
	kv, bad := parseKV(manifest, manifestKeys)
	chk := func(k string, re *regexp.Regexp, what string) {
		if v, ok := kv[k]; ok && !re.MatchString(v) {
			bad = append(bad, k+" is not "+what+": "+v)
		}
	}
	chk("commit", commitRe, "a 40-digit commit hash")
	chk("r39-hash", hex64Re, "a 64-digit sha256")
	chk("wrapper-r39-hash", hex64Re, "a 64-digit sha256")
	if v, ok := kv["wrapper-state-at-build"]; ok && v != "APPROVED" && v != "UNKNOWN" {
		bad = append(bad, "wrapper-state-at-build is neither APPROVED nor UNKNOWN: "+v)
	}
	chk("go-sum-sha256", hex64Re, "a 64-digit sha256")
	chk("binary-sha256", hex64Re, "a 64-digit sha256")
	chk("binary-size", sizeRe, "a byte count")
	if v, ok := kv["manifest-version"]; ok && v != "1" {
		bad = append(bad, "manifest-version is not 1: "+v)
	}
	if v, ok := kv["vcs-modified"]; ok && v != "false" {
		bad = append(bad, "vcs-modified is "+v+"; a release is built from a clean commit")
	}
	if v, ok := kv["version"]; ok {
		if c := kv["commit"]; !commitRe.MatchString(c) || len(v) < 7 || !strings.HasPrefix(c, v) {
			bad = append(bad, "version "+v+" is not an abbreviation (7 or more digits) of the commit "+c)
		}
	}
	if v, ok := kv["target"]; ok && !platformRe.MatchString(v) {
		bad = append(bad, "target is not <os>/<arch> of the control list: "+v)
	}
	if v, ok := kv["image"]; ok && !releaseImageRe.MatchString(v) {
		bad = append(bad, "image is not digest-pinned on our mirror: "+v)
	}
	if pin != nil {
		for _, k := range []string{"image", "go-version"} {
			if kv[k] != pin[k] {
				bad = append(bad, fmt.Sprintf("%s %q differs from %s %q", k, kv[k], ReleasePinFile, pin[k]))
			}
		}
		if kv["image-platform"] != pin["platform"] {
			bad = append(bad, fmt.Sprintf("image-platform %q differs from %s platform %q", kv["image-platform"], ReleasePinFile, pin["platform"]))
		}
	}
	if v, ok := kv["build-command"]; ok {
		for _, need := range []string{"-trimpath", "-buildvcs=true", "-s -w -X "} {
			if !strings.Contains(v, need) {
				bad = append(bad, "build-command lacks "+need)
			}
		}
	}
	if v, ok := kv["go-env"]; ok {
		for _, need := range []string{"CGO_ENABLED=0", "GOFLAGS=-mod=readonly", "GOWORK=off", "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org"} {
			if !strings.Contains(v, need) {
				bad = append(bad, "go-env lacks "+need)
			}
		}
	}
	if v, ok := kv["go-env"]; ok && !strings.Contains(v, "GOAMD64=v1") && !strings.Contains(v, "GOARM64=v8.0") {
		bad = append(bad, "go-env lacks GOAMD64=v1 (amd64) or GOARM64=v8.0 (arm64): the instruction-set level is stated, not left to the image default")
	}
	if currentHash != "" && kv["r39-hash"] != currentHash {
		bad = append(bad, fmt.Sprintf("r39-hash %s is not the hash of this tree (%s): a security-critical file changed after the release was built; rebuild with `make release`", kv["r39-hash"], currentHash))
	}
	return kv, bad
}
