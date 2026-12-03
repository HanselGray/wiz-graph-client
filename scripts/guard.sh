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
#           Build inputs that swap code while go.mod, go.sum and the control hash stay as they are (the fix of the 2026-12-03 review
#           and its follow-up; each was reproduced before it was refused):
#             GOWORK other than off, in the environment (as passed in GUARD_ORIG_GOWORK before the Makefile pinned it), in the GOENV
#               file, or implied by a go.work in this directory or any parent (read with GOWORK unset), because a go.work can replace
#               any module;
#             GOROOT that is not the toolchain's own (the effective value must equal what the go command derives with GOROOT unset
#               and the GOENV file ignored), because another GOROOT supplies another standard library and compiler;
#             any GOCACHEPROG (an external program can hand back any compiled object), any GOEXPERIMENT, GO111MODULE other than
#               on or auto, GOTOOLCHAIN naming a toolchain from PATH (a `path` toolchain is not downloaded from the checksum-verified
#               proxy), and GOFLAGS containing -overlay, -toolexec, -pkgdir or -mod=vendor (besides -insecure, -mod=mod, -modfile).
#           Not refused, by design: GOCACHE and GOMODCACHE.  `make verify` runs `go mod verify`, which compares the extracted
#           modules with go.sum, and TestTheModuleCacheMatchesGoSum does the same for a plain `go test`.  A poisoned GOCACHE
#           (planted action and output entries) cannot be detected from here; `make release` (scripts/release.sh) builds in a container whose GOCACHE is an empty tmpfs.
# Run it through `make guard`: the Makefile exports GOWORK=off, and a direct run without that export is refused for GOWORK.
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
    *-overlay*|*-toolexec*|*-pkgdir*|*-mod=vendor*) fail "GOFLAGS contains '$f'; -overlay, -toolexec, -pkgdir and -mod=vendor change what is compiled and are forbidden";;
  esac
done

[ "$(effective GOTOOLCHAIN)" != "local" ] || fail "GOTOOLCHAIN=local is not used for releases"
case "$(effective GOTOOLCHAIN)" in
  *path*) fail "GOTOOLCHAIN is '$(effective GOTOOLCHAIN)'; a toolchain taken from PATH is not downloaded from the checksum-verified proxy";;
esac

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

# the fix: a go.work replaces modules while go.mod, go.sum and the control hash do not move.  The Makefile pins GOWORK=off, so the build it
# starts ignores any workspace; the guard still refuses the situations in which a plain `go test`, `go vet` or an IDE in this
# tree would use one, because a green `make` next to a different `go test` is the gap the review found.
orig_gowork="${GUARD_ORIG_GOWORK:-}"
if [ -n "$orig_gowork" ] && [ "$orig_gowork" != "off" ]; then
  fail "GOWORK is set in the process environment ('$orig_gowork'); a workspace can replace any module without touching go.mod or go.sum. Unset it"
fi
gowork="$(effective GOWORK)"
[ "$gowork" = "off" ] || fail "GOWORK is '$gowork'; it must be off (the Makefile exports GOWORK=off; the control, the fix)"
unpinned_gowork="$(env -u GOWORK go env GOWORK 2>/dev/null)"
case "$unpinned_gowork" in
  ""|off) ;;
  *) fail "a go.work applies here when GOWORK is not pinned ('$unpinned_gowork', from a go.work in this directory or a parent, or from the GOENV file); remove it, because plain go commands in this tree would compile the modules it names";;
esac

# GOROOT: the effective value must be the toolchain's own.  `env -u GOROOT GOENV=off go env GOROOT` is what the go command derives
# when neither the variable nor the GOENV file may speak.
goroot="$(effective GOROOT)"
derived_goroot="$(env -u GOROOT GOENV=off go env GOROOT 2>/dev/null)"
[ -n "$derived_goroot" ] && [ "$goroot" = "$derived_goroot" ] || fail "GOROOT is '$goroot', not the toolchain's own '$derived_goroot'; another GOROOT supplies another standard library and compiler. Unset GOROOT and remove it from the GOENV file"

cacheprog="$(effective GOCACHEPROG)"
[ -z "$cacheprog" ] || fail "GOCACHEPROG is '$cacheprog'; an external cache program can hand back any compiled object for any package, so it is forbidden"
exper="$(effective GOEXPERIMENT)"
[ -z "$exper" ] || fail "GOEXPERIMENT is '$exper'; it selects other runtime and library code and is forbidden"
case "$(effective GO111MODULE)" in
  ""|on|auto) ;;
  *) fail "GO111MODULE is '$(effective GO111MODULE)'; outside module mode go.mod and go.sum are not consulted";;
esac

if [ "$bad" -eq 0 ]; then
  echo "guard ok: GOSUMDB=$sumdb GOPROXY=$proxy GOPRIVATE=$priv GOTOOLCHAIN=$(effective GOTOOLCHAIN) GOWORK=$gowork"
fi
exit "$bad"
