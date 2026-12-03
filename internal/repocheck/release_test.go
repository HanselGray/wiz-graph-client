package repocheck

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const goodImage = "cgr.dev/chainguard/go@sha256:a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8"

func goodPin(mods ...func(string) string) []byte {
	p := "image: " + goodImage + "\nplatform: linux/amd64\ngo-version: go1.27.4\n" +
		"index-digest: sha256:efd9a73a3a1d37fa9a207ab859d7f9d09eb9023d1f2e9438b45714ffc6a582b2\n" +
		"config-digest: sha256:1bcdca5cfce8e57454dfdf319c945b56cc374465c5dae712b6ef0de87dd3a6c2\nsource-tag: example.com/go:1.27.4-r0\n"
	for _, m := range mods {
		p = m(p)
	}
	return []byte(p)
}

const goodMod = "module x\n\ngo 1.25\n\ntoolchain go1.27.4\n"

func replace(old, new string) func(string) string {
	return func(s string) string { return strings.Replace(s, old, new, 1) }
}

// ---- the real pin ----------------------------------------------------------------------------------------------------------
func TestTheRealReleasePinIsDigestPinnedAndMatchesGoMod(t *testing.T) {
	kv, bad := CheckReleasePin(read(t, ReleasePinFile), read(t, "go.mod"))
	if len(bad) > 0 {
		t.Fatalf("%s: %v", ReleasePinFile, bad)
	}
	if !strings.Contains(kv["image"], "@sha256:") || strings.Contains(strings.SplitN(kv["image"], "@", 2)[0], ":") {
		t.Fatalf("image is not named by digest alone: %s", kv["image"])
	}
}

// Seeded negatives: each of these pins must be refused, and for the stated reason.
func TestSeededNegativeReleasePins(t *testing.T) {
	cases := map[string]struct {
		pin  []byte
		mod  string
		want string
	}{
		"a tag instead of a digest":             {goodPin(replace("@sha256:a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", ":1.27.4-r0")), goodMod, "image must be"},
		"latest":                                {goodPin(replace("@sha256:a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", ":latest")), goodMod, "image must be"},
		"a tag before the digest":               {goodPin(replace("go@sha256", "go:1.27.4@sha256")), goodMod, "image must be"},
		"no registry host":                      {goodPin(replace("registry.example.com/", "")), goodMod, "image must be"},
		"another registry":                      {goodPin(replace("registry.example.com", "cgr.dev")), goodMod, "image must be"},
		"a look-alike registry":                 {goodPin(replace("registry.example.com/", "registry.example.com.evil.example/")), goodMod, "image must be"},
		"a short digest":                        {goodPin(replace("a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", "a6d5d9386f70")), goodMod, "image must be"},
		"an upper-case digest":                  {goodPin(replace("a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", "A6D5D9386F70AAAE6D1B102D34A02828E353CD502ED546EF85DA8C4B94EFE3C8")), goodMod, "image must be"},
		"a md5-style algorithm":                 {goodPin(replace("@sha256:", "@sha512:")), goodMod, "image must be"},
		"a go older than the minimum":           {goodPin(replace("go1.27.4", "go1.27.3")), "module x\n\ntoolchain go1.27.3\n", "below the control minimum"},
		"go 1.25":                               {goodPin(replace("go1.27.4", "go1.25.6")), "module x\n\ntoolchain go1.25.6\n", "below the control minimum"},
		"a go that is not exact":                {goodPin(replace("go1.27.4", "go1.27")), goodMod, "one exact version"},
		"a go range":                            {goodPin(replace("go1.27.4", "go1.27.4+")), goodMod, "one exact version"},
		"a go that differs from go.mod":         {goodPin(replace("go1.27.4", "go1.27.5")), goodMod, "must equal the toolchain line"},
		"a go.mod without a toolchain line":     {goodPin(), "module x\n\ngo 1.25\n", "must equal the toolchain line"},
		"a darwin image":                        {goodPin(replace("linux/amd64", "darwin/arm64")), goodMod, "darwin is a build target"},
		"an unknown platform":                   {goodPin(replace("linux/amd64", "windows/amd64")), goodMod, "platform is not one of"},
		"an unknown key":                        {goodPin(func(s string) string { return s + "build-time: 2026-12-03\n" }), goodMod, "is not allowed"},
		"a repeated key":                        {goodPin(func(s string) string { return s + "platform: linux/amd64\n" }), goodMod, "appears twice"},
		"a missing key":                         {goodPin(replace("platform: linux/amd64\n", "")), goodMod, "key platform is missing"},
		"a line without a value":                {goodPin(func(s string) string { return s + "oops\n" }), goodMod, "is not \"key: value\""},
		"a bad config digest":                   {goodPin(replace("sha256:1bcdca5cfce8e57454dfdf319c945b56cc374465c5dae712b6ef0de87dd3a6c2", "sha256:1bcd")), goodMod, "config-digest is not"},
		"trailing spaces on a value":            {goodPin(replace("go1.27.4\n", "go1.27.4 \n")), goodMod, "is not \"key: value\""},
		"an empty file":                         {nil, goodMod, "key image is missing"},
		"an image without any digest or tag":    {goodPin(replace("@sha256:a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", "")), goodMod, "image must be"},
		"a digest with a tag-looking host:port": {goodPin(replace("registry.example.com/", "registry.example.com:5000/")), goodMod, "image must be"},
	}
	for name, c := range cases {
		_, bad := CheckReleasePin(c.pin, []byte(c.mod))
		if len(bad) == 0 {
			t.Errorf("%s: not refused", name)
			continue
		}
		if !strings.Contains(strings.Join(bad, "\n"), c.want) {
			t.Errorf("%s: refused for another reason, want %q: %v", name, c.want, bad)
		}
	}
	if _, bad := CheckReleasePin(goodPin(), []byte(goodMod)); len(bad) != 0 {
		t.Fatalf("the control pin is refused: %v", bad)
	}
}

// The two messages that tell a person what to fix when a tag is used, checked on their own.
func TestTheTagMessagesAreSpecific(t *testing.T) {
	_, bad := CheckReleasePin(goodPin(replace("@sha256:a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", ":1.27.4-r0")), []byte(goodMod))
	if !strings.Contains(strings.Join(bad, "\n"), "never named by tag") {
		t.Errorf("a tag-only image does not say so: %v", bad)
	}
	_, bad = CheckReleasePin(goodPin(replace("go@sha256", "go:1.27.4@sha256")), []byte(goodMod))
	if !strings.Contains(strings.Join(bad, "\n"), "carries a tag before the digest") {
		t.Errorf("a tag before the digest does not say so: %v", bad)
	}
}

// ---- the manifest ----------------------------------------------------------------------------------------------------------
const commit40 = "31701f2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const hash64 = "2ef502c0eabc4e3a0a596274164b5aa467f2638c5ec8bc74a83c725e65546877"

func goodManifest(mods ...func(string) string) []byte {
	m := "# comment\nmanifest-version: 1\nmodule: example.invalid/wiz-graph-client\ncommit: " + commit40 + "\nversion: " + commit40[:12] + "\ntarget: linux/amd64\n" +
		"image: " + goodImage + "\nimage-platform: linux/amd64\nwrapper-r39-hash: " + hash64 + "\nwrapper-state-at-build: UNKNOWN\ngo-version: go1.27.4\n" +
		"go-env: CGO_ENABLED=0 GOFLAGS=-mod=readonly GOWORK=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=go1.27.4 GOAMD64=v1\n" +
		"build-command: go build -trimpath -buildvcs=true -ldflags \"-s -w -X example.invalid/internal/version.Version=31701f2aaaaa\" -o /out/x ./cmd/x\n" +
		"r39-hash: " + hash64 + "\ngo-sum-sha256: " + hash64 + "\nvcs-modified: false\nbinary: wiz-graph-client-linux-amd64\nbinary-sha256: " + hash64 + "\nbinary-size: 9160704\n"
	for _, f := range mods {
		m = f(m)
	}
	return []byte(m)
}

func TestTheReleaseManifestChecksAgainstThePinAndTheTree(t *testing.T) {
	pin, bad := CheckReleasePin(goodPin(), []byte(goodMod))
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	if _, bad := CheckReleaseManifest(goodManifest(), pin, hash64); len(bad) != 0 {
		t.Fatalf("the control manifest is refused: %v", bad)
	}
	if _, bad := CheckReleaseManifest(goodManifest(), nil, ""); len(bad) != 0 {
		t.Fatalf("without a pin and a tree hash the manifest is refused: %v", bad)
	}
	cases := map[string]struct {
		m           []byte
		currentHash string
		want        string
	}{
		"a stale the control hash":                  {goodManifest(), strings.Repeat("0", 64), "is not the hash of this tree"},
		"another image":                     {goodManifest(replace("a6d5d9386f70", "b6d5d9386f70")), hash64, "differs from"},
		"a tag image":                       {goodManifest(replace("@sha256:a6d5d9386f70aaae6d1b102d34a02828e353cd502ed546ef85da8c4b94efe3c8", ":1.27.4")), hash64, "image is not digest-pinned"},
		"another go":                        {goodManifest(replace("go-version: go1.27.4", "go-version: go1.27.5")), hash64, "go-version"},
		"another platform":                  {goodManifest(replace("image-platform: linux/amd64", "image-platform: linux/arm64")), hash64, "image-platform"},
		"a short commit":                    {goodManifest(replace("commit: "+commit40, "commit: 31701f2")), hash64, "40-digit commit"},
		"a version that is not the commit":  {goodManifest(replace("version: 31701f2aaaaa", "version: 1")), hash64, "is not an abbreviation"},
		"a short version":                   {goodManifest(replace("version: 31701f2aaaaa", "version: 31701f")), hash64, "is not an abbreviation"},
		"a dirty build":                     {goodManifest(replace("vcs-modified: false", "vcs-modified: true")), hash64, "clean commit"},
		"a bad binary hash":                 {goodManifest(replace("binary-sha256: "+hash64, "binary-sha256: abc")), hash64, "binary-sha256 is not"},
		"a zero binary size":                {goodManifest(replace("binary-size: 9160704", "binary-size: 0")), hash64, "binary-size is not"},
		"a build time":                      {goodManifest(func(s string) string { return s + "built-at: 2026-12-03T10:00:00Z\n" }), hash64, "is not allowed"},
		"a build host":                      {goodManifest(func(s string) string { return s + "host: build-01\n" }), hash64, "is not allowed"},
		"a build user":                      {goodManifest(func(s string) string { return s + "user: alice\n" }), hash64, "is not allowed"},
		"a build line without -trimpath":    {goodManifest(replace("-trimpath ", "")), hash64, "lacks -trimpath"},
		"a build line without buildvcs":     {goodManifest(replace("-buildvcs=true ", "")), hash64, "lacks -buildvcs=true"},
		"cgo on":                            {goodManifest(replace("CGO_ENABLED=0", "CGO_ENABLED=1")), hash64, "lacks CGO_ENABLED=0"},
		"a workspace":                       {goodManifest(replace("GOWORK=off", "GOWORK=/x/go.work")), hash64, "lacks GOWORK=off"},
		"the checksum database off":         {goodManifest(replace("GOSUMDB=sum.golang.org", "GOSUMDB=off")), hash64, "lacks GOSUMDB=sum.golang.org"},
		"the image default instruction set": {goodManifest(replace("GOAMD64=v1", "GOAMD64=v2")), hash64, "lacks GOAMD64=v1"},
		"another proxy":                     {goodManifest(replace("GOPROXY=https://proxy.golang.org", "GOPROXY=direct")), hash64, "lacks GOPROXY"},
		"another manifest version":          {goodManifest(replace("manifest-version: 1", "manifest-version: 2")), hash64, "manifest-version"},
		"another target":                    {goodManifest(replace("target: linux/amd64", "target: plan9/386")), hash64, "target is not"},
		"a missing line":                    {goodManifest(replace("binary-size: 9160704\n", "")), hash64, "key binary-size is missing"},
		"no wrapper hash":                 {goodManifest(replace("wrapper-r39-hash: "+hash64+"\n", "")), hash64, "key wrapper-r39-hash is missing"},
		"a bad wrapper hash":              {goodManifest(replace("wrapper-r39-hash: "+hash64, "wrapper-r39-hash: abc")), hash64, "wrapper-r39-hash is not"},
		"no wrapper state":                {goodManifest(replace("wrapper-state-at-build: UNKNOWN\n", "")), hash64, "key wrapper-state-at-build is missing"},
		"a wrapper state that is neither": {goodManifest(replace("UNKNOWN", "PENDING")), hash64, "neither APPROVED nor UNKNOWN"},
		"a lower-case wrapper state":      {goodManifest(replace("UNKNOWN", "approved")), hash64, "neither APPROVED nor UNKNOWN"},
	}
	for name, c := range cases {
		_, bad := CheckReleaseManifest(c.m, pin, c.currentHash)
		if len(bad) == 0 {
			t.Errorf("%s: not refused", name)
			continue
		}
		if !strings.Contains(strings.Join(bad, "\n"), c.want) {
			t.Errorf("%s: refused for another reason, want %q: %v", name, c.want, bad)
		}
	}
}

// A manifest in the repository, once there, must agree with the pin and be well formed.  Its the control hash is NOT compared here: the
// hash moves with every edit to a security-critical file, and `go test` must not turn red between a change and the next release;
// `make release-check` compares it, and that is the gate before a release is signed off.
func TestTheCommittedManifestAgreesWithThePin(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(root(), ReleaseManifestFile))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("no release manifest has been built yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	pin, bad := CheckReleasePin(read(t, ReleasePinFile), read(t, "go.mod"))
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	if _, bad := CheckReleaseManifest(data, pin, ""); len(bad) > 0 {
		t.Fatalf("%s: %v", ReleaseManifestFile, bad)
	}
}

// ---- the scripts and the Makefile keep what the release promises ----------------------------------------------------------------
func TestTheReleaseScriptsKeepTheirHardening(t *testing.T) {
	host := string(read(t, "scripts/release.sh"))
	for _, need := range []string{
		"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never", `"type=bind,src=$tmp/src,dst=/src,readonly"`,
		`--user "$uid:$gid"`, "-e GOWORK=off", "-e GOFLAGS=-mod=readonly", "-e CGO_ENABLED=0", "-e GOPROXY=https://proxy.golang.org", "-e GOSUMDB=sum.golang.org",
		"-e GOENV=off", `-e GOTOOLCHAIN="$gover"`, "-e GOAMD64=v1", "-e GOARM64=v8.0", "--tmpfs \"/work:rw,exec,", "git clone --quiet --no-local --no-checkout", "core.hooksPath=/dev/null",
		"working tree is not clean", "is not a digest-pinned reference", "GIT_CONFIG_GLOBAL=/dev/null",
		"is not path-clean", "wrapper-r39-hash: $wq_hash", "wrapper-state-at-build: $wq_state", "the commit's security/bridge-pins.txt says",
	} {
		if !strings.Contains(host, need) {
			t.Errorf("scripts/release.sh lacks %q", need)
		}
	}
	for _, forbid := range []string{"--privileged", "docker.sock", " -v /", " -v \"", " -v $", " -v ~", " -v .", "--volume", "--network=host", ":latest", "--pull=always", "GOFLAGS=-mod=mod", "GOPROXY=direct", "GOSUMDB=off", "GONOSUMDB", "go mod vendor"} {
		if strings.Contains(host, forbid) {
			t.Errorf("scripts/release.sh contains %q", forbid)
		}
	}
	inner := string(read(t, "scripts/release-inner.sh"))
	for _, need := range []string{"running as root", "go mod download", "make verify", `make build OUT="/out/$name"`, "BUILDVCS=true", "vcs.modified=false", "-trimpath=true",
		"CGO_ENABLED=0", `"$GOTOOLCHAIN" = "$RELEASE_GO_VERSION"`, "GOAMD64 must be v1", "GOARM64 must be v8.0", "is not empty at the start", "working tree is not clean", "git rev-parse HEAD"} {
		if !strings.Contains(inner, need) {
			t.Errorf("scripts/release-inner.sh lacks %q", need)
		}
	}
	mk := string(read(t, "Makefile"))
	for _, need := range []string{"go run ./tools/repocheck release-pin", "scripts/release.sh build", "scripts/release.sh verify", "go run ./tools/repocheck release-manifest",
		"-buildvcs=$(BUILDVCS)", "-o $(OUT)"} {
		if !strings.Contains(mk, need) {
			t.Errorf("Makefile lacks %q", need)
		}
	}
	for _, f := range []string{"scripts/release.sh", "scripts/release-inner.sh", "scripts/release-selftest.sh"} {
		fi, err := os.Stat(filepath.Join(root(), f))
		if err != nil || fi.Mode()&0o100 == 0 {
			t.Errorf("%s is missing or not executable", f)
		}
	}
	list := string(read(t, ListFile))
	for _, f := range []string{ReleasePinFile, "scripts/release.sh", "scripts/release-inner.sh", "scripts/release-selftest.sh"} {
		if !strings.Contains(list, "\n"+f+"\n") {
			t.Errorf("%s is not in %s, so the control hash does not bind it", f, ListFile)
		}
	}
	if strings.Contains(list, "\n"+ReleaseManifestFile+"\n") {
		t.Errorf("%s must not be in %s: it records the hash, so it cannot be inside it", ReleaseManifestFile, ListFile)
	}
}

// scripts/release-selftest.sh plays the host script against a stub docker: refusals, the manifest, verify, and the arguments the
// container gets.
func TestTheReleaseSelfTestBehaves(t *testing.T) {
	for _, tool := range []string{"git", "go", "tar", "bash", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	cmd := exec.Command("bash", filepath.Join(root(), "scripts", "release-selftest.sh"))
	cmd.Dir = root()
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("release self-test failed: %v\n%s", err, out)
	}
	for _, want := range []string{"ok   an image named by tag is refused", "ok   a dirty tree (untracked file) is refused", "ok   the manifest passes repocheck release-manifest",
		"ok   verify fails when the rebuilt binary differs", "ok   the source clone is mounted read-only", "all release cases behave"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("self-test output lacks %q:\n%s", want, out)
		}
	}
}
