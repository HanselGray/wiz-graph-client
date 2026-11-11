#!/usr/bin/env bash
# guard-selftest.sh: prove that `make guard` fires.  Each case builds a hostile environment (shell variables and GOENV
# files of the kind `go env -w` writes) and asserts that `make guard` exits non-zero with a "refusing to build" line;
# the control cases assert that a clean environment passes and that GOPROXY is pinned whatever the environment says.
# Read-only: it writes only temporary GOENV files.  Exit 0 when every case behaves.  Requires make and go on PATH.
set -u
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0

run_guard() { # run_guard <goenv file content or ""> [VAR=value ...]; prints output, returns the exit status
  local content="$1"; shift
  printf '%s' "$content" > "$tmp/goenv"
  env GOENV="$tmp/goenv" "$@" make -s guard 2>&1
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
# values persisted with `go env -w` (the reader's probe: these passed the old guard)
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
expect_ok      "GOENV: GONOPROXY=own path"     $'GONOPROXY=git.example.com/*\n' "guard ok:"
# `go env` itself fails: the message must say so and must not report empty settings as if they were values
out="$(run_guard "" GOTOOLCHAIN=bogus)"
if ! grep -q 'go env. failed' <<<"$out" || grep -q "GOSUMDB is ''" <<<"$out"; then
  echo "FAIL the failed-go-env message is wrong: $out"; fails=$((fails + 1))
else
  echo "ok   message when go env fails"
fi
# GOPROXY is pinned, not inherited: a hostile value in the environment or the GOENV file never reaches the build
expect_ok      "GOENV GOPROXY=direct is overridden by the pin"   $'GOPROXY=direct\n' "GOPROXY=https://proxy.golang.org"
expect_ok      "env GOPROXY=mirror is overridden by the pin"      ""  "GOPROXY=https://proxy.golang.org" GOPROXY=https://mirror.example.com/api/go/go
# the guard itself calls `go env`: make sure it really reads the GOENV file (a guard that ignores it would pass this)
printf 'GONOSUMDB=*\n' > "$tmp/goenv"
if [ "$(GOENV="$tmp/goenv" go env GONOSUMDB)" != "*" ]; then
  echo "FAIL the self-test's GOENV file is not seen by go env"; fails=$((fails + 1))
fi
if [ "$fails" -ne 0 ]; then echo "guard self-test: $fails FAILED"; exit 1; fi
echo "guard self-test: all cases behave"
