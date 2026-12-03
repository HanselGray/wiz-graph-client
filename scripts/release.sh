#!/usr/bin/env bash
# release.sh: the reproducible release build of wiz-graph-client.  Run it as `make release` or `make release-verify`.
#
#   scripts/release.sh build    clone HEAD (a clean tree is required), build it in the digest-pinned Chainguard Go container, write the binary to
#                               bin/release/ and the record to security/release-manifest.txt
#   scripts/release.sh verify   clone the commit named in security/release-manifest.txt, build it the same way in a fresh container, and require the
#                               manifest text and the binary to be identical (exit 1 on any difference); writes nothing into the repository
#
# Why a container: the toolchain, the OS libraries and the user that run the build are the same bytes on every machine and on every day,
# because the image is named by digest in security/release-image.txt (a tag is never used).  Why a clone: the build sees exactly the commit,
# never the working tree, the ignored files in it, a go.work above it or a host cache.
#
# What the container gets: the clone read-only; an empty tmpfs for HOME, TMPDIR, GOPATH, GOMODCACHE and GOCACHE (so every run starts with
# empty caches); one fresh output directory; a read-only root file system; no capabilities and no new privileges; the host user's uid (not
# root); only the environment listed below.  It does not get the host's GOPATH, GOMODCACHE, GOCACHE, HOME, credentials, docker socket or
# any Go setting from the caller's shell.
# Modules: `go mod download` runs inside the container against https://proxy.golang.org with the checksum database on (the source accepted for this
# module on 2026-11-11), checked against go.sum and `go mod verify`.  The alternative, mounting the host's module cache read-only with GOPROXY=off,
# was not chosen: it would make the build depend on whatever is in a host cache.  The price is outbound HTTPS from the container at build time.
#
# The wrapper directory: the Python bridge is not in this repository, so the build also
# records the state of the sibling directory wrapper_DIR (absolute; default ../wrapper).  A build REFUSES unless that directory is path-clean
# (the rule: git status of the directory itself shows nothing) and its four pinned files hash to the lines of security/bridge-pins.txt of the commit
# being built; it then writes wrapper-r39-hash (the rule, tools/r39-hash.py of that directory) and wrapper-state-at-build (APPROVED or UNKNOWN, the rule)
# into the manifest.  verify requires the same hash again (a changed bridge needs a new `make release`) and compares the state line loosely: the state
# changes when the user commits hash-record.txt, which is not a change to the binary.  The binary itself embeds the pins and does not depend on
# the directory, so the rebuild stays identical.
#
# Environment (all optional):  wrapper_DIR;  RELEASE_GOOS and RELEASE_GOARCH (default linux and amd64; any of linux or darwin with amd64 or arm64 is
# accepted, only linux/amd64 has been proven reproducible);  RELEASE_DOCKER (the docker command, default docker).
# Needs on the host: git, docker, sha256sum, awk, diff, install, mktemp.  The image must be loadable: `docker pull` of the pinned reference
# (docker login to registry.example.com first) or an earlier `docker load` of the same digest.
# Exit codes: 0 built (or, for verify, identical); 1 refused or different; 2 usage.
set -euo pipefail
fail() { echo "release: $*" >&2; exit 1; }

mode="${1:-}"
case "$mode" in build|verify) ;; *) echo "usage: scripts/release.sh build|verify" >&2; exit 2;; esac
[ "$#" -eq 1 ] || { echo "usage: scripts/release.sh build|verify" >&2; exit 2; }

docker="${RELEASE_DOCKER:-docker}"
goos="${RELEASE_GOOS:-linux}"
goarch="${RELEASE_GOARCH:-amd64}"
for t in git "$docker" sha256sum awk diff install mktemp id; do type -P "$t" >/dev/null 2>&1 || fail "$t is not installed"; done

cd "$(dirname "$0")/.."
root="$(pwd -P)"
[ "$(git rev-parse --show-toplevel 2>/dev/null)" = "$root" ] || fail "$root is not the top of a git repository"
# the user's git configuration (hooks, autocrlf, filters, safe.directory games) must not shape the clone
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0

manifest_file="security/release-manifest.txt"
manifest_get() { awk -v k="$1" 'index($0, k ": ") == 1 { print substr($0, length(k) + 3) }' "$manifest_file"; }

case "$mode" in
  build)
    # the manifest is this script's own output; it does not enter the clone, so it does not make the tree dirty
    dirty="$(git status --porcelain --untracked-files=all -- . ":(exclude)$manifest_file")"
    [ -z "$dirty" ] || fail "the working tree is not clean (a release is built from a commit):"$'\n'"$dirty"
    commit="$(git rev-parse --verify 'HEAD^{commit}')"
    ;;
  verify)
    [ -f "$manifest_file" ] || fail "$manifest_file does not exist; run \`make release\` first"
    commit="$(manifest_get commit)"
    case "$commit" in *[!0-9a-f]*|"") fail "$manifest_file has no valid commit line";; esac
    [ "${#commit}" -eq 40 ] || fail "$manifest_file has no valid commit line"
    git cat-file -e "$commit^{commit}" 2>/dev/null || fail "commit $commit of the manifest is not in this repository"
    goos_arch="$(manifest_get target)"
    goos="${goos_arch%/*}"; goarch="${goos_arch#*/}"
    ;;
esac
case "$goos/$goarch" in linux/amd64|linux/arm64|darwin/amd64|darwin/arm64) ;; *) fail "target $goos/$goarch is not one of the control targets";; esac

tmp="$(mktemp -d "${TMPDIR:-/tmp}/wiz-graph-client-release.XXXXXXXX")"
case "$tmp" in /*/wiz-graph-client-release.*) ;; *) fail "unexpected temporary directory $tmp";; esac
chmod 0700 "$tmp"
trap 'rm -rf -- "$tmp"' EXIT

echo "== cloning $commit into a fresh directory"
git clone --quiet --no-local --no-checkout -c core.autocrlf=false -c core.hooksPath=/dev/null "$root" "$tmp/src"
git -C "$tmp/src" -c core.autocrlf=false -c advice.detachedHead=false checkout --quiet --detach "$commit"
[ "$(git -C "$tmp/src" rev-parse HEAD)" = "$commit" ] || fail "the clone is not at $commit"
mkdir "$tmp/out"

# the image is the one the COMMIT names, not the one in a possibly newer working tree
pin_get() {
  local n
  n="$(awk -v k="$1" 'index($0, k ": ") == 1 { c++ } END { print c + 0 }' "$tmp/src/security/release-image.txt")"
  [ "$n" -eq 1 ] || fail "security/release-image.txt must have exactly one '$1' line (found $n)"
  awk -v k="$1" 'index($0, k ": ") == 1 { print substr($0, length(k) + 3) }' "$tmp/src/security/release-image.txt"
}
image="$(pin_get image)"
platform="$(pin_get platform)"
gover="$(pin_get go-version)"
manifest_digest="${image##*@}"
config_digest="$(pin_get config-digest)"
[[ "$image" =~ ^mirror\.example\.tech/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$ ]] || fail "image '$image' is not a digest-pinned reference on registry.example.com"
[[ "$gover" =~ ^go1\.[0-9]+\.[0-9]+$ ]] || fail "go-version '$gover' is not one exact Go version"
[ "$platform" = "linux/amd64" ] || [ "$platform" = "linux/arm64" ] || fail "platform '$platform' is not a Linux image platform"
module="$(awk '$1 == "module" { print $2; exit }' "$tmp/src/go.mod")"
[ -n "$module" ] || fail "no module line in go.mod"
version="${commit:0:12}"

# ---- the wrapper directory ------------------------------------------------------------------------------
wq="${wrapper_DIR:-$root/../wrapper}"
case "$wq" in /*) ;; *) fail "wrapper_DIR must be an absolute path, got '$wq'";; esac
[ -d "$wq" ] && [ ! -L "$wq" ] || fail "no wrapper directory at $wq (set wrapper_DIR); a release is not built without it"
wq="$(cd "$wq" && pwd -P)"
r39tool="$wq/tools/r39-hash.py"
[ -f "$r39tool" ] || fail "$r39tool does not exist: $wq is not the wrapper directory"
wq_rc=0
wq_dirty="$(python3 -I "$r39tool" status --dir "$wq")" || wq_rc=$?   # 0 clean, 1 dirty paths listed, anything else is an error
[ "$wq_rc" -le 1 ] || fail "tools/r39-hash.py status failed for $wq (exit $wq_rc)"
[ -z "$wq_dirty" ] || fail "the wrapper directory is not path-clean; commit or discard these first, then \`make bridge-pins\` if a bridge file changed:"$'\n'"$wq_dirty"
pins_file="$tmp/src/security/bridge-pins.txt"
[ -f "$pins_file" ] || fail "the commit has no security/bridge-pins.txt"
npins=0
while IFS= read -r pl; do
  [[ "$pl" =~ ^([0-9a-f]{64})\ \ ([A-Za-z0-9_./-]+)$ ]] || fail "security/bridge-pins.txt has a malformed line: $pl"
  want="${BASH_REMATCH[1]}"; rel="${BASH_REMATCH[2]}"
  [ -f "$wq/$rel" ] && [ ! -L "$wq/$rel" ] || fail "pinned file $rel is not a regular file in $wq"
  got="$(sha256sum "$wq/$rel" | awk '{print $1}')"
  [ "$got" = "$want" ] || fail "pinned file $rel in $wq hashes to $got, the commit's security/bridge-pins.txt says $want; run \`make bridge-pins\`, commit, and release again"
  npins=$((npins + 1))
done < "$pins_file"
[ "$npins" -eq 4 ] || fail "security/bridge-pins.txt has $npins lines, expected 4"
wq_hash="$(python3 -I "$r39tool" hash --quiet --dir "$wq")" || fail "tools/r39-hash.py hash failed for $wq"
[[ "$wq_hash" =~ ^[0-9a-f]{64}$ ]] || fail "the wrapper the control hash is not a sha256: $wq_hash"
wq_state="$(python3 -I "$r39tool" state --dir "$wq")" || fail "tools/r39-hash.py state failed for $wq"
case "$wq_state" in APPROVED|UNKNOWN) ;; *) fail "unexpected wrapper state '$wq_state'";; esac

if ! "$docker" image inspect "$image" >/dev/null 2>&1; then
  echo "== pulling $image"
  "$docker" pull --quiet --platform "$platform" "$image" >/dev/null || fail "cannot pull $image (docker login registry.example.com; or docker load the image of that digest)"
fi
local_id="$("$docker" image inspect --format '{{.Id}}' "$image")"
{ [ "$local_id" = "$manifest_digest" ] || [ "$local_id" = "$config_digest" ]; } || fail "the local image $image has id $local_id, which is neither the pinned manifest nor the pinned config digest"

# Instruction-set level: the Chainguard go defaults to GOAMD64=v2 (upstream Go: v1), a default the image could change in any release.  The
# release states it: v1 runs on every x86-64 CPU, v8.0 on every arm64 CPU.  `go env GOAMD64` is recorded in the manifest.
case "$goarch" in
  amd64) arch_env=(-e GOAMD64=v1);;
  arm64) arch_env=(-e GOARM64=v8.0);;
esac
uid="$(id -u)"; gid="$(id -g)"
[ "$uid" -ne 0 ] || fail "run the release build as an unprivileged user, not root"
echo "== building in $image"
"$docker" run --rm --pull=never --platform "$platform" \
  --user "$uid:$gid" \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=1024 --memory=6g --memory-swap=6g \
  --tmpfs "/work:rw,exec,nosuid,nodev,size=3g,uid=$uid,gid=$gid,mode=0700" \
  --tmpfs "/tmp:rw,noexec,nosuid,nodev,size=64m" \
  --mount "type=bind,src=$tmp/src,dst=/src,readonly" \
  --mount "type=bind,src=$tmp/out,dst=/out" \
  --workdir /src \
  -e HOME=/work/home -e TMPDIR=/work/tmp -e GOPATH=/work/gopath -e GOMODCACHE=/work/gopath/pkg/mod -e GOCACHE=/work/gocache \
  -e GOENV=off -e GOTOOLCHAIN="$gover" -e GOFLAGS=-mod=readonly -e GOWORK=off -e GOPROXY=https://proxy.golang.org -e GOSUMDB=sum.golang.org \
  -e 'GOPRIVATE=git.example.com/*' -e CGO_ENABLED=0 "${arch_env[@]}" \
  -e GIT_CONFIG_NOSYSTEM=1 -e GIT_CONFIG_GLOBAL=/dev/null -e GIT_OPTIONAL_LOCKS=0 -e GIT_TERMINAL_PROMPT=0 \
  -e RELEASE_COMMIT="$commit" -e RELEASE_VERSION="$version" -e RELEASE_GO_VERSION="$gover" -e RELEASE_GOOS="$goos" -e RELEASE_GOARCH="$goarch" \
  --entrypoint /usr/bin/bash "$image" /src/scripts/release-inner.sh

facts="$tmp/out/facts.txt"
[ -f "$facts" ] || fail "the container left no facts file"
fact() { awk -v k="$1" 'index($0, k ": ") == 1 { print substr($0, length(k) + 3) }' "$facts"; }
name="$(fact binary)"
[ "$name" = "wiz-graph-client-$goos-$goarch" ] || fail "unexpected binary name '$name'"
[ -f "$tmp/out/$name" ] || fail "the container left no binary"
host_sha="$(sha256sum "$tmp/out/$name" | awk '{print $1}')"
host_size="$(wc -c < "$tmp/out/$name" | tr -d ' ')"
[ "$host_sha" = "$(fact binary-sha256)" ] || fail "the binary on the host ($host_sha) is not the one the container reported"
[ "$host_size" = "$(fact binary-size)" ] || fail "the binary size on the host ($host_size) is not the one the container reported"

{
  echo "# wiz-graph-client release manifest.  Written by scripts/release.sh; checked by \`make release-check\`."
  echo "# Deterministic: no time, host or user.  \`make release-verify\` rebuilds the commit named here and requires this exact text."
  echo "manifest-version: 1"
  echo "module: $module"
  echo "commit: $commit"
  echo "version: $version"
  echo "target: $goos/$goarch"
  echo "image: $image"
  echo "image-platform: $platform"
  echo "wrapper-r39-hash: $wq_hash"
  echo "wrapper-state-at-build: $wq_state"
  cat "$facts"
} > "$tmp/manifest.txt"

case "$mode" in
  build)
    install -d -m 0755 bin/release
    install -m 0755 "$tmp/out/$name" "bin/release/.$name.new"
    mv -f "bin/release/.$name.new" "bin/release/$name"
    install -m 0644 "$tmp/manifest.txt" "security/.release-manifest.new"
    mv -f "security/.release-manifest.new" "$manifest_file"
    echo "== bin/release/$name  sha256 $host_sha"
    echo "== wrote $manifest_file for commit $commit (commit it; \`make release-verify\` re-proves it)"
    ;;
  verify)
    # the state line changes at approval without any change to the binary: compare it loosely (the hash line is compared exactly)
    recorded_state="$(manifest_get wrapper-state-at-build)"
    [ "$wq_state" = "$recorded_state" ] || echo "== note: wrapper state was $recorded_state at build and is $wq_state now (not a difference)"
    sed -i "s/^wrapper-state-at-build: .*/wrapper-state-at-build: $recorded_state/" "$tmp/manifest.txt"
    if diff -u "$manifest_file" "$tmp/manifest.txt"; then
      echo "== release-verify: the rebuild of $commit is identical to $manifest_file (binary sha256 $host_sha)"
    else
      fail "the rebuild of $commit differs from $manifest_file (diff above)"
    fi
    ;;
esac
