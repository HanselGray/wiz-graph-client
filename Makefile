# wiz-graph-client build rules.  Every target is read-only except `build` (writes ./bin/wiz-graph-client) and
# `install` (writes ~/.wiz/bin/wiz-graph-client, from a release build only).  Nothing here talks to Wiz.
#
#   make verify     go mod verify, module allowlist, repository tree (no go.work, no vendor/, every file hashed), toolchain minimum, environment guards
#   make build      verify, then CGO_ENABLED=0 go build -trimpath ... -o bin/wiz-graph-client   (OUT=<path> and BUILDVCS=true|auto|false change the output and the VCS stamping)
#   make release    the reproducible release build: a fresh clone of HEAD built in the digest-pinned Chainguard Go container (security/release-image.txt),
#                   output bin/release/, record security/release-manifest.txt.  Refuses a dirty tree.  Needs docker; see README "Reproducible release".
#   make release-verify  rebuild the commit named in security/release-manifest.txt in a fresh container and require the identical manifest and binary
#   make release-check   offline: the image pin and the manifest are well formed, agree, and the manifest carries this tree's critical-files hash
#   make test       go test ./... (offline; fake servers on loopback)
#   make fuzz       go test -fuzz on the gate, the strict JSON reader, the query-file reader (and the YAML library under it), the bridge decoder, the JSON output writer, the string shortcut, the preset row writer and the response reader (FUZZTIME, default 100000x)
#   make cover      statement coverage per package
#   make static     go vet, staticcheck, gosec, govulncheck (source and binary) at the pinned versions below
#   make hash       the critical-files hash (SECURITY-CRITICAL.txt)
#   make install    copy bin/release/<binary of the manifest> to ~/.wiz/bin/wiz-graph-client (0700 directory, 0755 file) ONLY if its sha256 equals the
#                   manifest's binary-sha256 and the manifest's target is this host; otherwise refuse.  There is no host-build path.
#
# Tool versions are pinned here and are NOT in go.mod: the tools are fetched with `go run <tool>@<version>` from
# proxy.golang.org (checksum database on) and are never linked into the binary.

SHELL := /bin/bash

MODULE      := github.com/HanselGray/wiz-graph-client
# The version is text from a git tag name, which can hold quotes, semicolons and $( ): it is cut to a safe character set here and it reaches the
# shell only as the value of an exported variable (the recipe writes "$$VERSION"), never as make text that the shell would parse again.
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null | tr -c 'A-Za-z0-9._+\n-' '_' | grep . || echo dev)
export VERSION
# OUT and BUILDVCS exist for the release build (scripts/release-inner.sh builds into /out with -buildvcs=true, which fails when there is no git
# checkout instead of silently leaving the revision out).  Plain `make build` keeps its old behaviour.
OUT         ?= bin/wiz-graph-client
BUILDVCS    ?= auto
FUZZTIME    ?= 100000x
GATE_FUZZTIME ?= 100000x

# Modules only from the public proxy with the checksum database on.
ORIG_GOFLAGS := $(GOFLAGS)
ORIG_GOWORK  := $(GOWORK)
export GOTOOLCHAIN ?= auto
export GOFLAGS     := -mod=readonly
# A go.work file (in this directory, a parent, or named by GOWORK) can replace any module without touching go.mod, go.sum
# or the critical-files hash.  Workspace mode is off for every target; scripts/guard.sh also refuses a hostile or implied workspace.
export GOWORK      := off
# The module proxy is pinned, not inherited: no "direct", no mirror or other proxy, whatever the environment or `go env -w` says.
export GOPROXY     := https://proxy.golang.org
export CGO_ENABLED := 0
# GONOSUMDB, GONOSUMCHECK, GOINSECURE and GOSUMDB are deliberately neither exported nor unexported here: scripts/guard.sh
# reads their effective values through `go env` (which includes `go env -w` settings) and refuses the build.  The same holds for
# GOROOT, GOCACHEPROG, GOEXPERIMENT and GO111MODULE : they cannot be pinned to "empty", so the guard refuses them.

STATICCHECK_VERSION := v0.8.2
GOSEC_VERSION       := v2.30.0
GOVULNCHECK_VERSION := v1.9.0

.PHONY: all verify guard build test fuzz cover static vet hash install clean release release-verify release-check

all: build

# Refuse a build environment that weakens the checksum database or the module source.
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
	go build -trimpath -buildvcs=$(BUILDVCS) -ldflags "-s -w -X $(MODULE)/internal/version.Version=$$VERSION" -o $(OUT) ./cmd/wiz-graph-client
	@sha256sum $(OUT)
	@go version -m $(OUT) | head -3

# The release path runs on the host only as far as docker: scripts/release.sh clones HEAD, then runs `make verify` and `make build` inside the pinned
# container (scripts/release-inner.sh).  Nothing on the host is mounted read-write except a fresh temporary output directory.
release:
	scripts/release.sh build

release-verify:
	scripts/release.sh verify

release-check:
	go run ./tools/repocheck release-pin
	go run ./tools/repocheck release-manifest

test: guard
	go test -count=1 ./...

vet: guard
	go vet ./...

cover: guard
	go test -count=1 -cover ./...

fuzz: guard
	go test ./internal/gate -run '^$$' -fuzz '^FuzzGate$$' -fuzztime=$(GATE_FUZZTIME)
	go test ./internal/strictjson -run '^$$' -fuzz '^FuzzStrictJSON$$' -fuzztime=$(FUZZTIME)
	go test ./internal/yamlspec -run '^$$' -fuzz '^FuzzQuerySpec$$' -fuzztime=$(FUZZTIME)
	go test ./internal/yamlspec -run '^$$' -fuzz '^FuzzYAMLNode$$' -fuzztime=$(FUZZTIME)
	go test ./internal/bridge -run '^$$' -fuzz '^FuzzBridgeDecoder$$' -fuzztime=$(FUZZTIME)
	go test ./internal/sanitize -run '^$$' -fuzz '^FuzzAppendJSON$$' -fuzztime=$(FUZZTIME)
	go test ./internal/sanitize -run '^$$' -fuzz '^FuzzRenderShortcut$$' -fuzztime=$(FUZZTIME)
	go test ./internal/preset -run '^$$' -fuzz '^FuzzRowsMatchThePerRowCode$$' -fuzztime=$(FUZZTIME)
	go test ./internal/netio -run '^$$' -fuzz '^FuzzReadBody$$' -fuzztime=$(FUZZTIME)

static: vet build
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude-dir=semgrep ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -mode=binary bin/wiz-graph-client

hash:
	go run ./tools/repocheck hash

# The installed file is the released file.  `install` has no host-build path: it copies bin/release/<binary named in the manifest> only after that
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
	[ "$$target" = "$$host" ] || { echo "install: REFUSED: the manifest records a $$target binary, this host is $$host"; exit 1; }; \
	f="bin/release/$$name"; \
	{ [ -f "$$f" ] && [ ! -L "$$f" ]; } || { echo "install: REFUSED: no regular file $$f; run make release"; exit 1; }; \
	got="$$(sha256sum "$$f" | awk '{ print $$1 }')"; \
	[ "$$got" = "$$want" ] || { echo "install: REFUSED: $$f has sha256 $$got, the manifest records $$want"; exit 1; }; \
	dest="$$HOME/.wiz/bin/wiz-graph-client"; \
	install -d -m 0700 "$$HOME/.wiz" "$$HOME/.wiz/bin"; \
	install -m 0755 "$$f" "$$dest.new"; \
	got="$$(sha256sum "$$dest.new" | awk '{ print $$1 }')"; \
	[ "$$got" = "$$want" ] || { mv "$$dest.new" "$$dest.refused"; echo "install: REFUSED: the copy has sha256 $$got, the manifest records $$want; nothing installed (copy kept as $$dest.refused)"; exit 1; }; \
	mv "$$dest.new" "$$dest"; \
	echo "install: $$dest is $$name, sha256 $$want (the released binary)"; \
	"$$dest" version | head -3

clean:
	rm -rf bin
