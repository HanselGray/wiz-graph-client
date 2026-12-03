# wiz-graph-client build rules.  Every target is read-only except `build` (writes ./bin/wiz-graph-client) and
# `install` (writes ~/.wiz/bin/wiz-graph-client, from the signed release only).  Nothing here talks to Wiz.
# The Python bridge is NOT in this repository: it lives in ../wrapper; this binary pins it.
#
#   make verify     go mod verify, module allowlist, repository tree (no go.work, no vendor/, every file hashed), toolchain minimum, environment guards
#   make build      verify, then CGO_ENABLED=0 go build -trimpath ... -o bin/wiz-graph-client   (OUT=<path> and BUILDVCS=true|auto|false change the output and the VCS stamping)
#   make release    the reproducible release build: a fresh clone of HEAD built in the digest-pinned Chainguard Go container (security/release-image.txt),
#                   output bin/release/, record security/release-manifest.txt.  Refuses a dirty tree.  Needs docker; see README "Release build".
#   make release-verify  rebuild the commit named in security/release-manifest.txt in a fresh container and require the identical manifest and binary
#   make release-check   offline: the image pin and the manifest are well formed, agree, and the manifest carries this tree's the control hash, the pins equal
#                   the wrapper bridge files, and the manifest carries the wrapper directory's current the control hash
#   make test       go test ./... (offline; fake servers on loopback)
#   make fuzz       go test -fuzz on the gate, the strict JSON reader and the bridge decoder (FUZZTIME, default 100000x)
#   make cover      statement coverage per package
#   make static     go vet, staticcheck, gosec, govulncheck (source and binary) at the pinned versions below
#   make pytest     the Python bridge tests, which live in the wrapper directory (wrapper_DIR): runs `make test` there against bin/wiz-graph-client
#   make bridge-pins     regenerate security/bridge-pins.txt from the wrapper directory (it must be path-clean); then rebuild
#   make bridge-pins-check  the committed pins equal the three bridge files and the fixture copy in the wrapper directory
#   make hash       the control security-critical hash;  make approved  compares it with security/hash-record.txt
#   make install    copy bin/release/<binary of the manifest> to ~/.wiz/bin/wiz-graph-client (0700 directory, 0755 file) ONLY if its sha256 equals the
#                   manifest's binary-sha256 and the manifest's target is this host; otherwise refuse.  No host-build path; no bridge file is installed
#
# Tool versions are pinned here and are NOT in go.mod: the tools are fetched with `go run <tool>@<version>` from
# proxy.golang.org (checksum database on) and are never linked into the binary.

SHELL := /bin/bash

MODULE      := github.com/HanselGray/wiz-graph-ql-client
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# OUT and BUILDVCS exist for the release build (scripts/release-inner.sh builds into /out with -buildvcs=true, which fails when there is no git
# checkout instead of silently leaving the revision out).  Plain `make build` keeps its old behaviour.
OUT         ?= bin/wiz-graph-client
BUILDVCS    ?= auto
FUZZTIME    ?= 100000x
GATE_FUZZTIME ?= 100000x

# / the control: modules only from the public proxy with the checksum database on; own module path is the only GOPRIVATE entry.
ORIG_GOFLAGS := $(GOFLAGS)
ORIG_GOWORK  := $(GOWORK)
export GOTOOLCHAIN ?= auto
export GOFLAGS     := -mod=readonly
# the fix: a go.work file (in this directory, a parent, or named by GOWORK) can replace any module without touching go.mod, go.sum
# or the control hash.  Workspace mode is off for every target; scripts/guard.sh also refuses a hostile or implied workspace.
export GOWORK      := off
export GOPRIVATE   := git.example.com/*
# The module proxy is pinned, not inherited: no "direct", no mirror or other proxy, whatever the environment or `go env -w` says.
export GOPROXY     := https://proxy.golang.org
export CGO_ENABLED := 0
# GONOSUMDB, GONOSUMCHECK, GOINSECURE and GOSUMDB are deliberately neither exported nor unexported here: scripts/guard.sh
# reads their effective values through `go env` (which includes `go env -w` settings) and refuses the build.  The same holds for
# GOROOT, GOCACHEPROG, GOEXPERIMENT and GO111MODULE: they cannot be pinned to "empty", so the guard refuses them.

# The wrapper directory: an absolute path, default the sibling of this repository.  The Go tests that need it FAIL when it is
# missing; they never skip.  `make bridge-pins` and `make pytest` use it too.
export wrapper_DIR ?= $(abspath $(CURDIR)/../wrapper)

STATICCHECK_VERSION := v0.8.2
GOSEC_VERSION       := v2.30.0
GOVULNCHECK_VERSION := v1.9.0

.PHONY: all verify guard build test fuzz cover static vet pytest hash approved install clean release release-verify release-check bridge-pins bridge-pins-check wrapper-dir

all: build

# (2): refuse a build environment that weakens the checksum database or the module source.
guard:
	@GUARD_ORIG_GOFLAGS='$(ORIG_GOFLAGS)' GUARD_ORIG_GOWORK='$(ORIG_GOWORK)' scripts/guard.sh

verify: guard
	go mod verify
	go run ./tools/repocheck modules
	go run ./tools/repocheck tree
	go run ./tools/repocheck toolchain "$$(go env GOVERSION)"
	go run ./tools/repocheck release-pin

build: verify
	@mkdir -p $(dir $(OUT))
	go build -trimpath -buildvcs=$(BUILDVCS) -ldflags "-s -w -X $(MODULE)/internal/version.Version=$(VERSION)" -o $(OUT) ./cmd/wiz-graph-client
	@sha256sum $(OUT)
	@go version -m $(OUT) | head -3

# The release path runs on the host only as far as docker: scripts/release.sh clones HEAD, then runs `make verify` and `make build` inside the pinned
# container (scripts/release-inner.sh).  Nothing on the host is mounted read-write except a fresh temporary output directory.
release:
	scripts/release.sh build

release-verify:
	scripts/release.sh verify

release-check: wrapper-dir
	go run ./tools/repocheck release-pin
	go run ./tools/repocheck bridge-pins-check "$(wrapper_DIR)"
	go run ./tools/repocheck release-manifest
	@want="$$(awk 'index($$0, "wrapper-r39-hash: ") == 1 { print substr($$0, 21) }' security/release-manifest.txt)"; \
	got="$$(python3 -I "$(wrapper_DIR)/tools/r39-hash.py" hash --quiet --dir "$(wrapper_DIR)")"; \
	if [ "$$want" = "$$got" ]; then echo "wrapper the control hash matches the manifest: $$got"; else echo "VIOLATION: the manifest records wrapper hash $$want, the directory hashes to $$got: a wrapper file changed after the release; make bridge-pins and make release"; exit 1; fi

test: guard
	go test -count=1 ./...

vet: guard
	go vet ./...

cover: guard
	go test -count=1 -cover ./...

fuzz: guard
	go test ./internal/gate -run '^$$' -fuzz '^FuzzGate$$' -fuzztime=$(GATE_FUZZTIME)
	go test ./internal/strictjson -run '^$$' -fuzz '^FuzzStrictJSON$$' -fuzztime=$(FUZZTIME)
	go test ./internal/bridge -run '^$$' -fuzz '^FuzzBridgeDecoder$$' -fuzztime=$(FUZZTIME)

static: vet build
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude-dir=semgrep ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -mode=binary bin/wiz-graph-client

wrapper-dir:
	@case "$(wrapper_DIR)" in /*) ;; *) echo "wrapper_DIR must be an absolute path, got '$(wrapper_DIR)'"; exit 1;; esac
	@test -d "$(wrapper_DIR)" -a -f "$(wrapper_DIR)/bridge.py" || { echo "no wrapper directory at $(wrapper_DIR) (set wrapper_DIR to an absolute path); this fails, it never skips"; exit 1; }

# the step: pins are regenerated here and committed; the file is written beside, then moved, so a failed run leaves the old pins.
bridge-pins: wrapper-dir
	go run ./tools/repocheck bridge-pins "$(wrapper_DIR)" > security/bridge-pins.txt.new
	mv security/bridge-pins.txt.new security/bridge-pins.txt
	@cat security/bridge-pins.txt

bridge-pins-check: wrapper-dir
	go run ./tools/repocheck bridge-pins-check "$(wrapper_DIR)"

# The wrapper suite, with the cross-root tests aimed at the binary just built (never ~/.wiz/bin by default here).
pytest: wrapper-dir build
	$(MAKE) -C "$(wrapper_DIR)" test WIZ_GRAPH_CLIENT_BIN="$(abspath bin/wiz-graph-client)"

hash:
	go run ./tools/repocheck hash

approved:
	go run ./tools/repocheck approved

#-06: the installed file is the signed file.  `install` has no host-build path: it copies bin/release/<binary named in the manifest> only after that
# file's sha256 equals the manifest's binary-sha256 and the manifest's target is this host's platform, copies it beside the destination, checks the copy
# again (a swap between the check and the copy is caught; a failed copy is moved aside to .refused, never installed) and then renames it into place.
# Any mismatch refuses and installs nothing.  Run `make release` (and commit the manifest) first.
install: guard
	@set -e; m=security/release-manifest.txt; \
	want="$$(awk '$$1 == "binary-sha256:" { print $$2 }' $$m)"; name="$$(awk '$$1 == "binary:" { print $$2 }' $$m)"; target="$$(awk '$$1 == "target:" { print $$2 }' $$m)"; \
	case "$$want" in [0-9a-f][0-9a-f]*) test "$${#want}" = 64 || want="";; *) want="";; esac; \
	case "$$name" in ""|*/*|.*) name="";; esac; \
	[ -n "$$want" ] && [ -n "$$name" ] || { echo "install: REFUSED: $$m has no usable binary and binary-sha256 lines; run make release"; exit 1; }; \
	host="$$(go env GOOS)/$$(go env GOARCH)"; \
	[ "$$target" = "$$host" ] || { echo "install: REFUSED: the manifest signs a $$target binary, this host is $$host"; exit 1; }; \
	f="bin/release/$$name"; \
	{ [ -f "$$f" ] && [ ! -L "$$f" ]; } || { echo "install: REFUSED: no regular file $$f; run make release"; exit 1; }; \
	got="$$(sha256sum "$$f" | awk '{ print $$1 }')"; \
	[ "$$got" = "$$want" ] || { echo "install: REFUSED: $$f has sha256 $$got, the manifest signs $$want"; exit 1; }; \
	dest="$$HOME/.wiz/bin/wiz-graph-client"; \
	install -d -m 0700 "$$HOME/.wiz" "$$HOME/.wiz/bin"; \
	install -m 0755 "$$f" "$$dest.new"; \
	got="$$(sha256sum "$$dest.new" | awk '{ print $$1 }')"; \
	[ "$$got" = "$$want" ] || { mv "$$dest.new" "$$dest.refused"; echo "install: REFUSED: the copy has sha256 $$got, the manifest signs $$want; nothing installed (copy kept as $$dest.refused)"; exit 1; }; \
	mv "$$dest.new" "$$dest"; \
	echo "install: $$dest is $$name, sha256 $$want (the signed release)"; \
	"$$dest" version | head -3

clean:
	rm -rf bin
