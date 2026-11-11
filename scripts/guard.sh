#!/usr/bin/env bash
# guard.sh: refuse a build environment that weakens the supply-chain settings of the control (2) and the control.  Called by `make guard`
# (which `make verify`, `make build` and `make test` depend on).
#
# It reads the EFFECTIVE value of every setting through `go env`, so values persisted with `go env -w` (the GOENV file)
# are seen as well as shell variables.  An earlier version tested shell variables that the Makefile had just unexported,
# and so could never fire.
#
# Refused:  GOSUMDB other than sum.golang.org (so GOSUMDB=off is refused);  any non-empty GONOSUMDB, GONOSUMCHECK or
#           GOINSECURE;  GOFLAGS containing -insecure, -mod=mod or -modfile (as set in the environment, in the GOENV file,
#           or as passed in GUARD_ORIG_GOFLAGS by the Makefile before it pinned GOFLAGS);  GOTOOLCHAIN=local;
#           an effective GOPROXY other than https://proxy.golang.org (the Makefile pins it, so a GOENV or environment
#           value, a mirror URL or "direct" cannot reach the build);  a GOPRIVATE or GONOPROXY other than the module's own
#           path (GONOPROXY may also be empty);  and a `go env` that fails, with that error shown, because then no setting
#           can be read.
# Output: one "refusing to build:" line per problem on stderr, exit status 1; on success one line per setting on stdout.
# Read-only.  Requires `go` on PATH.
set -u
bad=0
fail() { echo "refusing to build: $*" >&2; bad=1; }

effective() { go env "$1" 2>/dev/null; }

# If `go env` itself fails (for example GOSUMDB=off makes the toolchain download refuse, or GOTOOLCHAIN is invalid), no
# effective value can be read.  Say so once and refuse, instead of reporting empty values as if they were the settings.
if ! probe_err="$(go env GOSUMDB 2>&1 >/dev/null)"; then
  fail "\`go env\` failed, so the effective build settings cannot be read: $(printf '%s' "$probe_err" | head -n 1)"
  exit 1
fi

sumdb="$(effective GOSUMDB)"
[ "$sumdb" = "sum.golang.org" ] || fail "GOSUMDB is '$sumdb'; it must be sum.golang.org (the checksum database must stay on; the control)"

own="git.example.com/*"
for v in GONOSUMDB GONOSUMCHECK GOINSECURE; do
  eff="$(effective "$v")"
  envv="${!v:-}"
  # `go env GONOSUMDB` defaults to the value of GOPRIVATE, which is our own module path and nothing else
  [ -z "$eff" ] || { [ "$v" = "GONOSUMDB" ] && [ "$eff" = "$own" ]; } || fail "$v is set to '$eff' (go env); it is forbidden in the build environment"
  [ -z "$envv" ] || { [ "$v" = "GONOSUMDB" ] && [ "$envv" = "$own" ]; } || fail "$v is set in the process environment ('$envv'); it is forbidden"
done

flags_file="$(env -u GOFLAGS go env GOFLAGS 2>/dev/null)"
for f in "${GUARD_ORIG_GOFLAGS:-}" "${GOFLAGS:-}" "$flags_file"; do
  case "$f" in
    *-insecure*|*-mod=mod*|*-modfile*) fail "GOFLAGS contains '$f'; -insecure, -mod=mod and -modfile are forbidden";;
  esac
done

[ "$(effective GOTOOLCHAIN)" != "local" ] || fail "GOTOOLCHAIN=local is not used for releases"

proxy="$(effective GOPROXY)"
[ "$proxy" = "https://proxy.golang.org" ] || fail "GOPROXY is '$proxy'; it must be exactly https://proxy.golang.org (no direct, no other proxy; the control)"

# GONOPROXY would fetch modules straight from their VCS and bypass the pinned proxy.  `go env GONOPROXY` defaults to GOPRIVATE,
# which is our own module path, so empty and that path are the only accepted values.
noproxy="$(effective GONOPROXY)"
{ [ -z "$noproxy" ] || [ "$noproxy" = "$own" ]; } || fail "GONOPROXY is '$noproxy'; it must be empty or our own module path (modules would bypass the pinned proxy; the control)"
if [ -n "${GONOPROXY:-}" ] && [ "$GONOPROXY" != "$own" ]; then
  fail "GONOPROXY is set in the process environment ('$GONOPROXY'); it is forbidden"
fi

priv="$(effective GOPRIVATE)"
[ "$priv" = "git.example.com/*" ] || fail "GOPRIVATE is '$priv'; only our own module path may be private"

if [ "$bad" -eq 0 ]; then
  echo "guard ok: GOSUMDB=$sumdb GOPROXY=$proxy GOPRIVATE=$priv GOTOOLCHAIN=$(effective GOTOOLCHAIN)"
fi
exit "$bad"
