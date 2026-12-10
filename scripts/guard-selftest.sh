#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# guard-selftest.sh: prove that `make guard` fires.  Each case builds a hostile environment (shell variables and GOENV
# files of the kind `go env -w` writes) and asserts that `make guard` exits non-zero with a "refusing to build" line;
# the control cases assert that a clean environment passes and that GOPROXY is pinned whatever the environment says.
# Hermetic: every Go setting the guard reads is unset before each case, so a GOSUMDB or GOFLAGS exported in the caller's
# shell cannot override the GOENV file a case seeds, and cannot make a control case fail.
# Read-only: it writes only temporary files (GOENV files and, for the go.work cases, a copy of the repository).
# Exit 0 when every case behaves.  Requires make, go, tar and bash on PATH.
set -u
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0

# every variable the guard, the Makefile or `go env` reads; unset first, then the case's own settings are applied
scrub=(-u GOSUMDB -u GONOSUMDB -u GONOSUMCHECK -u GOINSECURE -u GOFLAGS -u GOPROXY -u GOPRIVATE -u GONOPROXY -u GOTOOLCHAIN
       -u GOWORK -u GOROOT -u GOCACHEPROG -u GOEXPERIMENT -u GO111MODULE -u GOENV -u GUARD_ORIG_GOFLAGS -u GUARD_ORIG_GOWORK)

run_guard() { # run_guard <goenv file content or ""> [VAR=value ...]; prints output, returns the exit status
  local content="$1"; shift
  printf '%s' "$content" > "$tmp/goenv"
  env "${scrub[@]}" GOENV="$tmp/goenv" "$@" make -s guard 2>&1
}

run_guard_in() { # run_guard_in <directory> <goenv file content> [VAR=value ...]: the guard of a repository copy elsewhere
  local dir="$1" content="$2"; shift 2
  printf '%s' "$content" > "$tmp/goenv"
  (cd "$dir" && env "${scrub[@]}" GOENV="$tmp/goenv" "$@" make -s guard 2>&1)
}

expect_refused_in() { # name directory content [env...]
  local name="$1" dir="$2" content="$3"; shift 3
  local out rc
  out="$(run_guard_in "$dir" "$content" "$@")"; rc=$?
  if [ "$rc" -ne 0 ] && grep -q "refusing to build: a go.work applies here" <<<"$out"; then
    echo "ok   refused: $name"
  else
    echo "FAIL not refused for the right reason: $name (rc=$rc): $out"; fails=$((fails + 1))
  fi
}

expect_refused() { # name content [env...]
  local name="$1" content="$2"; shift 2
  local out rc
  out="$(run_guard "$content" "$@")"; rc=$?
  if [ "$rc" -ne 0 ] && grep -q "refusing to build" <<<"$out"; then
    echo "ok   refused: $name"
  else
    echo "FAIL not refused: $name (rc=$rc): $out"; fails=$((fails + 1))
  fi
}

expect_refused_why() { # name reason-pattern content [env...]: refused, and the refusal message matches the pattern
  local name="$1" why="$2" content="$3"; shift 3
  local out rc
  out="$(run_guard "$content" "$@")"; rc=$?
  if [ "$rc" -ne 0 ] && grep -q "refusing to build:.*$why" <<<"$out"; then
    echo "ok   refused: $name"
  else
    echo "FAIL not refused for the right reason: $name (rc=$rc, wanted '$why'): $out"; fails=$((fails + 1))
  fi
}

expect_ok() { # name content pattern [env...]
  local name="$1" content="$2" pat="$3"; shift 3
  local out rc
  out="$(run_guard "$content" "$@")"; rc=$?
  if [ "$rc" -eq 0 ] && grep -q -- "$pat" <<<"$out"; then
    echo "ok   passes: $name"
  else
    echo "FAIL control failed: $name (rc=$rc): $out"; fails=$((fails + 1))
  fi
}

expect_ok      "clean environment" "" "guard ok: GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org"
# values persisted with `go env -w` (these passed an earlier version of the guard)
expect_refused "GOENV: GOSUMDB=off"            $'GOSUMDB=off\n'
expect_refused "GOENV: GONOSUMDB=*"            $'GONOSUMDB=*\n'
expect_refused "GOENV: GOINSECURE=*"           $'GOINSECURE=*\n'
expect_refused "GOENV: all three"              $'GOSUMDB=off\nGONOSUMDB=*\nGOINSECURE=*\n'
expect_refused "GOENV: GOSUMDB=sum.example.com" $'GOSUMDB=sum.example.com\n'
expect_refused "GOENV: GOFLAGS=-insecure"      $'GOFLAGS=-insecure\n'
expect_refused "GOENV: GOFLAGS=-mod=mod"       $'GOFLAGS=-mod=mod\n'
# shell variables
expect_refused "env: GONOSUMDB"                ""  GONOSUMDB='*'
expect_refused "env: GONOSUMCHECK"             ""  GONOSUMCHECK=1
expect_refused "env: GOINSECURE"               ""  GOINSECURE='*'
expect_refused "env: GOSUMDB=off"              ""  GOSUMDB=off
expect_refused "env: GOFLAGS=-insecure"        ""  GOFLAGS=-insecure
expect_refused "env: GOFLAGS=-mod=mod -x"      ""  GOFLAGS='-x -mod=mod'
expect_refused "env: GOTOOLCHAIN=local"        ""  GOTOOLCHAIN=local
expect_refused "GOENV: GONOPROXY=*"            $'GONOPROXY=*\n'
expect_refused "env: GONOPROXY=*"              ""  GONOPROXY='*'
expect_refused "GOENV: GONOPROXY=example.com"  $'GONOPROXY=example.com\n'
expect_refused "GOENV: GOPRIVATE=example.com"  $'GOPRIVATE=example.com\n'
expect_refused "env: GOPRIVATE=example.com"    ""  GOPRIVATE=example.com
# anything that can substitute code while go.mod, go.sum and the critical-files hash stay the same.  Each of these was reproduced
# green before the guard read it.  These cases also assert the REASON, so a refusal caused by something
# else (for example a `go env` that fails on a hostile value) cannot pass for the control it is meant to prove.
toolchain_root="$(env "${scrub[@]}" GOENV=off go env GOROOT)"
fakeroot="$tmp/fakeroot"; mkdir -p "$fakeroot"; cp "$toolchain_root/go.env" "$fakeroot/go.env"  # a go.env keeps go env itself working
mkdir -p "$tmp/pathbin"; ln -s "$toolchain_root/bin/go" "$tmp/pathbin/go1.27.5"                  # a go1.27.5 that PATH can find
expect_ok      "env: GOWORK=off"               ""  "guard ok:.*GOWORK=off" GOWORK=off
expect_refused_why "env: GOWORK=<file>"        "GOWORK is set in the process environment" ""  GOWORK="$tmp/elsewhere/go.work"
expect_refused_why "GOENV: GOWORK=<file>"      "a go.work applies here"  $'GOWORK=/nonexistent/go.work\n'
# GOROOT (environment or GOENV file) only takes effect when the go on PATH is itself the pinned version: a launcher that switches
# toolchains ignores it (measured: a build with GOROOT=<planted tree> through a go1.25 launcher did not load the planted code).
# So these cases run with the toolchain's own go first on PATH, which is the setup in which the swap was reproduced.
expect_refused_why "env: GOROOT=<other tree>"  "GOROOT is"  ""  GOROOT="$fakeroot" PATH="$toolchain_root/bin:$PATH"
expect_refused_why "GOENV: GOROOT=<other tree>" "GOROOT is"  "GOROOT=$fakeroot"$'\n' PATH="$toolchain_root/bin:$PATH"
expect_refused_why "env: GOCACHEPROG"          "GOCACHEPROG is"  ""  GOCACHEPROG=/bin/true
expect_refused_why "GOENV: GOCACHEPROG"        "GOCACHEPROG is"  $'GOCACHEPROG=/bin/true\n'
expect_refused_why "env: GOEXPERIMENT"         "GOEXPERIMENT is"  ""  GOEXPERIMENT=newinliner
expect_refused_why "GOENV: GOEXPERIMENT"       "GOEXPERIMENT is"  $'GOEXPERIMENT=newinliner\n'
expect_refused_why "env: GO111MODULE=off"      "GO111MODULE is"  ""  GO111MODULE=off
expect_refused_why "GOENV: GO111MODULE=off"    "GO111MODULE is"  $'GO111MODULE=off\n'
expect_refused_why "env: GOTOOLCHAIN=go1.27.5+path" "taken from PATH" "" GOTOOLCHAIN=go1.27.5+path PATH="$tmp/pathbin:$PATH"
expect_refused_why "env: GOTOOLCHAIN=path"     "taken from PATH"  ""  GOTOOLCHAIN=path PATH="$tmp/pathbin:$PATH"
expect_refused_why "GOENV: GOFLAGS=-overlay"   "GOFLAGS contains"  $'GOFLAGS=-overlay=/tmp/o.json\n'
expect_refused_why "GOENV: GOFLAGS=-toolexec"  "GOFLAGS contains"  $'GOFLAGS=-toolexec=/tmp/wrap\n'
expect_refused_why "GOENV: GOFLAGS=-pkgdir"    "GOFLAGS contains"  $'GOFLAGS=-pkgdir=/tmp/pkg\n'
expect_refused_why "env: GOFLAGS=-mod=vendor"  "GOFLAGS contains"  ""  GOFLAGS=-mod=vendor
expect_refused_why "env: GOFLAGS=-overlay"     "GOFLAGS contains"  ""  GOFLAGS=-overlay=/tmp/o.json
# a go.work in the repository root, and one in a parent directory (the Makefile's GOWORK=off hides both from the build it starts;
# the guard still refuses them because plain go commands in the tree would use them)
repo_copy() { # repo_copy <destination>: the working tree without .git and bin
  mkdir -p "$1" && tar --exclude=./.git --exclude=./bin -cf - . | tar -xf - -C "$1"
}
repo_copy "$tmp/inroot"
printf 'go 1.25\n\nuse .\n' > "$tmp/inroot/go.work"
expect_refused_in "go.work in the repository root"     "$tmp/inroot" ""
repo_copy "$tmp/parentws/repo"
printf 'go 1.25\n\nuse ./repo\n' > "$tmp/parentws/go.work"
expect_refused_in "go.work in a parent directory"      "$tmp/parentws/repo" ""
rm -f "$tmp/parentws/go.work"
out="$(run_guard_in "$tmp/parentws/repo" "")"; rc=$?   # control: the same copy without the go.work passes
if [ "$rc" -eq 0 ]; then echo "ok   passes: repository copy without go.work"; else echo "FAIL control failed: repository copy (rc=$rc): $out"; fails=$((fails + 1)); fi
# `go env` itself fails: the message must say so and must not report empty settings as if they were values
out="$(run_guard "" GOTOOLCHAIN=bogus)"
if ! grep -q 'go env. failed' <<<"$out" || grep -q "GOSUMDB is ''" <<<"$out"; then
  echo "FAIL the failed-go-env message is wrong: $out"; fails=$((fails + 1))
else
  echo "ok   message when go env fails"
fi
# GOPROXY is pinned, not inherited: a hostile value in the environment or the GOENV file never reaches the build
expect_ok      "GOENV GOPROXY=direct is overridden by the pin"   $'GOPROXY=direct\n' "GOPROXY=https://proxy.golang.org"
expect_ok      "env GOPROXY=a mirror is overridden by the pin"      ""  "GOPROXY=https://proxy.golang.org" GOPROXY=https://mirror.example.com/api/go/go
# the guard itself calls `go env`: make sure it really reads the GOENV file (a guard that ignores it would pass this)
printf 'GONOSUMDB=*\n' > "$tmp/goenv"
if [ "$(env "${scrub[@]}" GOENV="$tmp/goenv" go env GONOSUMDB)" != "*" ]; then
  echo "FAIL the self-test's GOENV file is not seen by go env"; fails=$((fails + 1))
fi
if [ "$fails" -ne 0 ]; then echo "guard self-test: $fails FAILED"; exit 1; fi
echo "guard self-test: all cases behave"
