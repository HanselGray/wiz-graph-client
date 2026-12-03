#!/usr/bin/env bash
# release-selftest.sh: prove that scripts/release.sh refuses what it must refuse and hands the container exactly the hardening it promises.
# No real container runs: RELEASE_DOCKER points at a stub that records its arguments and plays the container (it writes a binary and
# the facts file into the output directory it was given).  The repository under test is a throw-away copy of the working tree, committed
# with a fixed identity, so the script is tested as it is on disk, committed or not.
# Cases: no arguments; a dirty tree; a tag in the pin; a missing manifest; a clean build with the stub (the manifest it writes passes
# `repocheck release-manifest`); a verify that matches; a verify against a different binary; and the docker arguments (read-only root,
# no capabilities, source read-only, non-root user, pinned Go settings, no host mounts but the clone and the output directory).
# The wrapper directory is a throw-away git copy of ../wrapper (or wrapper_DIR); the cases
# also cover a missing or relative directory, a dirty one, a pin mismatch, the two manifest lines, a verify after a wrapper change (refused) and
# a verify after only the state changed (accepted).
# Read-only against the real repository: it writes only under a temporary directory.  Exit 0 when every case behaves.
# Requires bash, git, go, tar, sha256sum on PATH.
set -u
here="$(cd "$(dirname "$0")/.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
fails=0
ok()   { echo "ok   $*"; }
bad()  { echo "FAIL $*"; fails=$((fails + 1)); }

# ---- the repository under test -----------------------------------------------------------------------------------------
repo="$tmp/repo"
mkdir -p "$repo" "$tmp/home"
(cd "$here" && git ls-files -co --exclude-standard -z | tar --null -T - -cf -) | tar -C "$repo" -xf -
rm -f "$repo/security/release-manifest.txt"   # the cases start from a repository that has never been released
cenv=(env -i PATH="$PATH" HOME="$tmp/home" TMPDIR="$tmp" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GOPATH="$(go env GOPATH)" GOMODCACHE="$(go env GOMODCACHE)" GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" GOENV=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org)
gitc() { "${cenv[@]}" git -C "$repo" -c user.name=selftest -c user.email=selftest@example.invalid "$@"; }
gitc init -q -b main
gitc add -A
gitc commit -q -m selftest
commit="$(gitc rev-parse HEAD)"

# ---- the wrapper directory under test (a throw-away git copy, committed clean) ----------------------------------------------------
real_wq="${wrapper_DIR:-$here/../wrapper}"
[ -d "$real_wq" ] || { echo "FAIL no wrapper directory at $real_wq (set wrapper_DIR); this test does not skip"; exit 1; }
real_wq="$(cd "$real_wq" && pwd -P)"
wqroot="$tmp/wqroot"
wq="$wqroot/wrapper"
mkdir -p "$wq"
(cd "$real_wq" && git ls-files -co --exclude-standard -z | tar --null -T - -cf -) | tar -C "$wq" -xf -
wgit() { "${cenv[@]}" git -C "$wqroot" -c user.name=selftest -c user.email=selftest@example.invalid "$@"; }
wgit init -q -b main
wgit add -A
wgit commit -q -m selftest-wrapper

# ---- the stub that plays docker ---------------------------------------------------------------------------------------------
pin_image="$(awk 'index($0, "image: ") == 1 { print substr($0, 8) }' "$repo/security/release-image.txt")"
pin_digest="${pin_image##*@}"
cat > "$tmp/docker" <<'STUB'
#!/usr/bin/env bash
# stub docker: `image inspect` answers with the pinned digest; `run` records its arguments and plays the container
case "$1 $2" in
  "image inspect")
    for a in "$@"; do [ "$a" = "--format" ] && { echo "$STUB_ID"; exit 0; }; done
    exit 0;;
esac
if [ "$1" = run ]; then
  printf '%s\n' "$@" > "$STUB_LOG"
  src=""; out=""
  for a in "$@"; do
    case "$a" in
      type=bind,src=*,dst=/src,readonly) src="${a#type=bind,src=}"; src="${src%,dst=/src,readonly}";;
      type=bind,src=*,dst=/out) out="${a#type=bind,src=}"; out="${out%,dst=/out}";;
    esac
  done
  [ -n "$src" ] && [ -n "$out" ] || { echo "stub: no /src or /out mount" >&2; exit 9; }
  name="wiz-graph-client-linux-amd64"
  printf 'stub binary %s\n' "$STUB_CONTENT" > "$out/$name"
  sha="$(sha256sum "$out/$name" | cut -d' ' -f1)"; size="$(wc -c < "$out/$name" | tr -d ' ')"
  r39="$(cd "$src" && go run ./tools/repocheck hash | tail -n 1)"
  {
    echo "go-version: go1.27.4"
    echo "go-env: CGO_ENABLED=0 GOFLAGS=-mod=readonly GOWORK=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=go1.27.4 GOENV=off GOOS=linux GOARCH=amd64 GOAMD64=v1"
    echo "build-command: go build -trimpath -buildvcs=true -ldflags \"-s -w -X example/internal/version.Version=stub\" -o /out/$name ./cmd/wiz-graph-client"
    echo "r39-hash: $r39"
    echo "go-sum-sha256: $(sha256sum "$src/go.sum" | cut -d' ' -f1)"
    echo "vcs-modified: false"
    echo "binary: $name"
    echo "binary-sha256: $sha"
    echo "binary-size: $size"
  } > "$out/facts.txt"
  exit 0
fi
echo "stub docker: unexpected call: $*" >&2; exit 9
STUB
chmod +x "$tmp/docker"

release() { # release <mode> [VAR=value ...]; runs scripts/release.sh in the repository under test with the stub
  local mode="$1"; shift
  (cd "$repo" && "${cenv[@]}" RELEASE_DOCKER="$tmp/docker" STUB_ID="$pin_digest" STUB_LOG="$tmp/docker-args.txt" STUB_CONTENT="${STUB_CONTENT:-one}" wrapper_DIR="$wq" "$@" scripts/release.sh "$mode" 2>&1)
}

# ---- cases ------------------------------------------------------------------------------------------------------------------
out="$(cd "$repo" && "${cenv[@]}" scripts/release.sh 2>&1)"; rc=$?
{ [ "$rc" -eq 2 ] && grep -q usage <<<"$out"; } && ok "no argument is a usage error" || bad "no argument (rc=$rc): $out"
out="$(cd "$repo" && "${cenv[@]}" scripts/release.sh build extra 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && ok "an extra argument is a usage error" || bad "extra argument (rc=$rc): $out"

out="$(release verify)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "does not exist" <<<"$out"; } && ok "verify without a manifest is refused" || bad "verify without manifest (rc=$rc): $out"

echo junk > "$repo/untracked-file.txt"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "working tree is not clean" <<<"$out" && grep -q "untracked-file.txt" <<<"$out"; } && ok "a dirty tree (untracked file) is refused" || bad "dirty tree (rc=$rc): $out"
rm -f "$repo/untracked-file.txt"
echo "// edit" >> "$repo/internal/version/version.go"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "working tree is not clean" <<<"$out"; } && ok "a dirty tree (modified file) is refused" || bad "modified tree (rc=$rc): $out"
gitc checkout -q -- internal/version/version.go

# a tag in the pin is refused (a tag can move)
sed -i "s#^image: .*#image: cgr.dev/chainguard/go:1.27.4-r0#" "$repo/security/release-image.txt"
gitc commit -q -am "tag pin"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "not a digest-pinned reference" <<<"$out"; } && ok "an image named by tag is refused" || bad "tag pin (rc=$rc): $out"
sed -i "s#^image: .*#image: ${pin_image/registry.example.com/registry.example.com}#" "$repo/security/release-image.txt"
gitc commit -q -am "foreign registry"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "not a digest-pinned reference on registry.example.com" <<<"$out"; } && ok "a registry other than our mirror is refused" || bad "foreign registry (rc=$rc): $out"
gitc reset -q --hard "$commit"

# the wrapper directory: missing, relative, dirty, pins that do not match
out="$(release build wrapper_DIR="$tmp/no-such-dir")"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "no wrapper directory" <<<"$out"; } && ok "a missing wrapper directory is refused" || bad "missing wrapper (rc=$rc): $out"
out="$(release build wrapper_DIR=wrapper)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "must be an absolute path" <<<"$out"; } && ok "a relative wrapper_DIR is refused" || bad "relative wrapper (rc=$rc): $out"
echo junk > "$wq/untracked.txt"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "not path-clean" <<<"$out" && grep -q "untracked.txt" <<<"$out"; } && ok "a dirty wrapper directory (untracked file) is refused" || bad "dirty wrapper (rc=$rc): $out"
rm -f "$wq/untracked.txt"
echo "# edit" >> "$wq/bridge.py"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "not path-clean" <<<"$out"; } && ok "a dirty wrapper directory (modified bridge file) is refused" || bad "modified wrapper (rc=$rc): $out"
wgit add -A; wgit commit -q -m "bridge change without make bridge-pins"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "bridge-pins.txt says" <<<"$out" && grep -q "bridge.py" <<<"$out"; } && ok "a committed bridge change that is not pinned is refused" || bad "unpinned bridge (rc=$rc): $out"
wgit reset -q --hard HEAD~1

# a clean build with the stub
out="$(release build)"; rc=$?
if [ "$rc" -eq 0 ] && [ -f "$repo/bin/release/wiz-graph-client-linux-amd64" ] && [ -f "$repo/security/release-manifest.txt" ]; then ok "a clean build writes bin/release/ and the manifest"; else bad "clean build (rc=$rc): $out"; fi
grep -q "^commit: $commit\$" "$repo/security/release-manifest.txt" && ok "the manifest names the commit that was built" || bad "manifest commit"
grep -q "^version: ${commit:0:12}\$" "$repo/security/release-manifest.txt" && ok "the version is the first 12 digits of the commit" || bad "manifest version"
out="$(cd "$repo" && "${cenv[@]}" go run ./tools/repocheck release-manifest 2>&1)"; rc=$?
{ [ "$rc" -eq 0 ] && grep -q "release manifest: ok" <<<"$out"; } && ok "the manifest passes repocheck release-manifest" || bad "release-manifest check (rc=$rc): $out"
wq_hash_now="$(python3 -I "$wq/tools/r39-hash.py" hash --quiet --dir "$wq")"
grep -q "^wrapper-r39-hash: $wq_hash_now\$" "$repo/security/release-manifest.txt" && ok "the manifest records the wrapper the control hash" || bad "manifest wrapper hash"
grep -qE '^wrapper-state-at-build: (APPROVED|UNKNOWN)$' "$repo/security/release-manifest.txt" && ok "the manifest records the wrapper state" || bad "manifest wrapper state"
if grep -Eqi '^(time|date|built|host|hostname|user|builder)' "$repo/security/release-manifest.txt"; then bad "the manifest carries a time, host or user key"; else ok "the manifest has no time, host or user line"; fi

cp "$repo/security/release-manifest.txt" "$tmp/manifest-first.txt"
out="$(release build)"; rc=$?
{ [ "$rc" -eq 0 ] && cmp -s "$tmp/manifest-first.txt" "$repo/security/release-manifest.txt"; } && ok "a second build writes the identical manifest" || bad "second build differs (rc=$rc)"
# the build left the repository dirty with the manifest; verify must not need it clean, and must pass against the same bytes
out="$(release verify)"; rc=$?
{ [ "$rc" -eq 0 ] && grep -q "identical" <<<"$out"; } && ok "verify passes when the rebuild is identical" || bad "verify identical (rc=$rc): $out"
# only the state line moves at approval: verify accepts that, with a note
cp "$repo/security/release-manifest.txt" "$tmp/manifest-keep.txt"
sed -i 's/^wrapper-state-at-build: .*/wrapper-state-at-build: APPROVED/' "$repo/security/release-manifest.txt"
out="$(release verify)"; rc=$?
{ [ "$rc" -eq 0 ] && grep -q "not a difference" <<<"$out"; } && ok "verify accepts a different wrapper state line" || bad "verify state (rc=$rc): $out"
cp "$tmp/manifest-keep.txt" "$repo/security/release-manifest.txt"
# a wrapper change after the build (the pinned files are unchanged, another critical file is) moves the hash: verify refuses
echo "# edit" >> "$wq/Makefile"; wgit add -A; wgit commit -q -m "wrapper change after the release"
out="$(release verify)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "wrapper-r39-hash" <<<"$out"; } && ok "verify fails when the wrapper hash changed since the build" || bad "verify wrapper change (rc=$rc): $out"
wgit reset -q --hard HEAD~1
out="$(release verify STUB_CONTENT=two)"; rc=$?
{ [ "$rc" -eq 1 ] && grep -q "differs from" <<<"$out"; } && ok "verify fails when the rebuilt binary differs" || bad "verify different (rc=$rc): $out"

# what the container is given
args="$tmp/docker-args.txt"
need() { grep -qxF -- "$1" "$args" && ok "docker run has $1" || bad "docker run lacks $1"; }
refuse() { grep -qE -- "$1" "$args" && bad "docker run has $2" || ok "docker run has no $2"; }
release build >/dev/null
need --read-only
need --cap-drop=ALL
need --security-opt=no-new-privileges
need --pull=never
grep -qE '^type=bind,src=/[^,]+,dst=/src,readonly$' "$args" && ok "the source clone is mounted read-only" || bad "the source mount is not read-only"
grep -qE '^type=bind,src=/[^,]+,dst=/out$' "$args" && ok "the output directory is the only writable mount" || bad "the output mount"
need GOWORK=off
need GOFLAGS=-mod=readonly
need CGO_ENABLED=0
need GOPROXY=https://proxy.golang.org
need GOSUMDB=sum.golang.org
need GOENV=off
need GOAMD64=v1
need GOTOOLCHAIN=go1.27.4
need --entrypoint
need "$pin_image"
grep -qxF "$(id -u):$(id -g)" "$args" && ok "docker run is not root (host uid:gid)" || bad "docker run user"
refuse '(^|=)--privileged' "--privileged"
refuse 'docker\.sock' "the docker socket"
refuse '^-v$|^--volume' "a -v/--volume mount (only --mount, so every mount is explicit)"
refuse "$tmp/home|/\.cache|/go/pkg|GOMODCACHE=/(root|home)|GOCACHE=/(root|home)" "a host cache or home directory"
refuse '^--network=(host|container)' "host networking"
mounts="$(grep -c '^type=bind' "$args")"
[ "$mounts" -eq 2 ] && ok "exactly two bind mounts (the clone read-only, the fresh output directory)" || bad "bind mount count is $mounts"
grep -qE '^GOCACHE=/work/' "$args" && grep -qE '^GOMODCACHE=/work/' "$args" && grep -qE '^GOPATH=/work/' "$args" && ok "every Go cache lives on the container's tmpfs under /work" || bad "cache paths are not under /work"
grep -qE '^/work:rw,exec,nosuid,nodev,' "$args" && ok "/work is a tmpfs (empty at every start)" || bad "/work is not a tmpfs"

if [ "$fails" -eq 0 ]; then echo "all release cases behave"; exit 0; fi
echo "$fails release case(s) failed" >&2
exit 1
