#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# release-inner.sh: the part of the release build that runs INSIDE the digest-pinned Chainguard Go container.  Started only by
# scripts/release.sh (never by hand, never on the host: it refuses to run as root, and it expects the container's tmpfs layout).
#
# The container gives it: the source as a git checkout of one commit, mounted read-only at /src; an empty tmpfs at /work holding HOME,
# TMPDIR, GOPATH, GOMODCACHE and GOCACHE (so every run starts with empty caches); an output directory at /out; a non-root user; no
# capabilities; the environment named below, and nothing else from the host.
#
# What it does, in order, and refuses at the first failure:
#   1. checks the environment it was given (not root, empty caches, the Go the pin names, the commit it was told to build, a clean tree)
#   2. go mod download  (GOPROXY=https://proxy.golang.org, checksum database on: the modules go.sum lists, verified against it)
#   3. make verify      (scripts/guard.sh, go mod verify, repocheck modules, tree, toolchain, release-pin)
#   4. make build OUT=/out/<name> BUILDVCS=true VERSION=<12 digits of the commit>   (CGO_ENABLED=0, -trimpath, -mod=readonly, -buildvcs=true)
#   5. checks what it built (vcs.revision is the commit, vcs.modified is false, trimpath, CGO off) and writes /out/facts.txt
# The facts file holds only values that the build itself determines; scripts/release.sh re-hashes the binary on the host and adds the pin.
# Required environment (set by release.sh): RELEASE_COMMIT RELEASE_VERSION RELEASE_GO_VERSION RELEASE_GOOS RELEASE_GOARCH, and the Go
# settings that the guard checks (GOFLAGS GOWORK GOPROXY GOSUMDB CGO_ENABLED GOTOOLCHAIN GOENV GOPATH GOMODCACHE GOCACHE).
# Needs outbound HTTPS to proxy.golang.org and sum.golang.org, and nothing else.  Writes only under /work and /out.
set -euo pipefail
fail() { echo "release build refused: $*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || fail "running as root; the release build runs as an unprivileged user"
for v in RELEASE_COMMIT RELEASE_VERSION RELEASE_GO_VERSION RELEASE_GOOS RELEASE_GOARCH GOFLAGS GOWORK GOPROXY GOSUMDB CGO_ENABLED GOTOOLCHAIN GOENV GOPATH GOMODCACHE GOCACHE HOME TMPDIR; do
  [ -n "${!v:-}" ] || fail "$v is not set"
done
[ "$PWD" = /src ] || fail "not started in /src"
[ -d /out ] && [ -w /out ] || fail "/out is not writable"
# the pinned settings, exactly (a value inherited from anywhere else would not be this one)
[ "$GOFLAGS" = "-mod=readonly" ] || fail "GOFLAGS is '$GOFLAGS'"
[ "$GOWORK" = "off" ] || fail "GOWORK is '$GOWORK'"
[ "$GOPROXY" = "https://proxy.golang.org" ] || fail "GOPROXY is '$GOPROXY'"
[ "$GOSUMDB" = "sum.golang.org" ] || fail "GOSUMDB is '$GOSUMDB'"
[ "$CGO_ENABLED" = "0" ] || fail "CGO_ENABLED is '$CGO_ENABLED'"
[ "$GOTOOLCHAIN" = "$RELEASE_GO_VERSION" ] || fail "GOTOOLCHAIN is '$GOTOOLCHAIN', not the pinned $RELEASE_GO_VERSION (never local, auto or path)"
[ "$GOENV" = "off" ] || fail "GOENV is '$GOENV'"
# the instruction-set level is stated, never the image's default (the Chainguard go defaults to GOAMD64=v2; upstream is v1)
case "$RELEASE_GOARCH" in
  amd64) [ "${GOAMD64:-}" = "v1" ] && [ -z "${GOARM64:-}" ] || fail "GOAMD64 must be v1 for amd64 (it is '${GOAMD64:-}')"; arch_env="GOAMD64=$GOAMD64";;
  arm64) [ "${GOARM64:-}" = "v8.0" ] && [ -z "${GOAMD64:-}" ] || fail "GOARM64 must be v8.0 for arm64 (it is '${GOARM64:-}')"; arch_env="GOARM64=$GOARM64";;
  *) fail "unexpected target architecture $RELEASE_GOARCH";;
esac
for v in GOPRIVATE GOROOT GOCACHEPROG GOEXPERIMENT GO111MODULE GONOSUMDB GONOSUMCHECK GOINSECURE GONOPROXY GOFIPS140 GO386 GOARM GOMIPS GOMIPS64 GOPPC64 GORISCV64 GOWASM; do
  [ -z "${!v:-}" ] || fail "$v is set ('${!v}')"
done

# a fresh tmpfs: every cache starts empty, so nothing from an earlier run or from the host can be reused
mkdir -p "$HOME" "$TMPDIR" "$GOPATH" "$GOCACHE"
for d in "$GOCACHE" "$GOPATH" "$TMPDIR"; do
  [ -z "$(ls -A "$d")" ] || fail "$d is not empty at the start of the build"
done

got="$(go env GOVERSION)"
[ "$got" = "$RELEASE_GO_VERSION" ] || fail "the image's go is $got, the pin says $RELEASE_GO_VERSION"
go version

head="$(git rev-parse HEAD)"
[ "$head" = "$RELEASE_COMMIT" ] || fail "the checkout is at $head, not at the commit to build ($RELEASE_COMMIT)"
[ -z "$(git status --porcelain --untracked-files=all)" ] || fail "the working tree is not clean; a release is built from a commit, not from a tree"

echo "== go mod download (modules from the public proxy, checked against go.sum and the checksum database)"
go mod download
echo "== make verify (guard, go mod verify, module allowlist, tree, toolchain, release pin)"
make verify
name="wiz-graph-client-$RELEASE_GOOS-$RELEASE_GOARCH"
echo "== make build"
GOOS="$RELEASE_GOOS" GOARCH="$RELEASE_GOARCH" make build OUT="/out/$name" VERSION="$RELEASE_VERSION" BUILDVCS=true

# what was built
info="$(go version -m "/out/$name")"
for want in $'\tbuild\t-trimpath=true' $'\tbuild\tCGO_ENABLED=0' $'\tbuild\tvcs.revision='"$RELEASE_COMMIT" $'\tbuild\tvcs.modified=false' $'\tbuild\t'"$arch_env"; do
  grep -qF -- "$want" <<<"$info" || fail "the binary's build info lacks: $(printf '%s' "$want" | tr '\t' ' ')"
done
build_cmd="$(make --no-print-directory -n build OUT="/out/$name" VERSION="$RELEASE_VERSION" BUILDVCS=true | grep -E '^go build ' | head -n 1)"
[ -n "$build_cmd" ] || fail "cannot read the go build line back from the Makefile"
critical="$(go run ./tools/repocheck hash | tail -n 1)"
sum="$(sha256sum go.sum | cut -d' ' -f1)"
bin_sha="$(sha256sum "/out/$name" | cut -d' ' -f1)"
bin_size="$(wc -c < "/out/$name" | tr -d ' ')"
{
  echo "go-version: $got"
  echo "go-env: CGO_ENABLED=$CGO_ENABLED GOFLAGS=$GOFLAGS GOWORK=$GOWORK GOPROXY=$GOPROXY GOSUMDB=$GOSUMDB GOTOOLCHAIN=$GOTOOLCHAIN GOENV=$GOENV GOOS=$RELEASE_GOOS GOARCH=$RELEASE_GOARCH $arch_env"
  echo "build-command: $build_cmd"
  echo "critical-hash: $critical"
  echo "go-sum-sha256: $sum"
  echo "vcs-modified: false"
  echo "binary: $name"
  echo "binary-sha256: $bin_sha"
  echo "binary-size: $bin_size"
} > /out/facts.txt
echo "== built $name sha256 $bin_sha"
