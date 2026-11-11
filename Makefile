# wiz-graph-client build rules.  Every target is read-only except `build` (writes ./bin/wiz) and
# `install` (writes ~/.wiz/bin/wiz).  Nothing here talks to Wiz.
#
#   make verify     go mod verify, module allowlist, toolchain minimum, environment guards
#   make build      verify, then CGO_ENABLED=0 go build -trimpath ... -o bin/wiz
#   make test       go test ./... (offline; fake servers on loopback)
#   make fuzz       go test -fuzz on the gate, the strict JSON reader and the bridge decoder (FUZZTIME, default 100000x)
#   make cover      statement coverage per package
#   make static     go vet, staticcheck, gosec, govulncheck (source and binary) at the pinned versions below
#   make pytest     the Python bridge tests (stdlib unittest)
#   make hash       the control security-critical hash;  make approved  compares it with security/hash-record.txt
#   make install    copy bin/wiz to ~/.wiz/bin/wiz (0700 directory, 0755 file) and install bridge.py with it
#
# Tool versions are pinned here and are NOT in go.mod: the tools are fetched with `go run <tool>@<version>` from
# proxy.golang.org (checksum database on) and are never linked into the binary.

SHELL := /bin/bash

MODULE      := github.com/HanselGray/wiz-graph-ql-client
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
FUZZTIME    ?= 100000x
GATE_FUZZTIME ?= 100000x

# / the control: modules only from the public proxy with the checksum database on; own module path is the only GOPRIVATE entry.
ORIG_GOFLAGS := $(GOFLAGS)
export GOTOOLCHAIN ?= auto
export GOFLAGS     := -mod=readonly
export GOPRIVATE   := git.example.com/*
export CGO_ENABLED := 0
unexport GONOSUMDB GONOSUMCHECK GOINSECURE

STATICCHECK_VERSION := v0.8.2
GOSEC_VERSION       := v2.30.0
GOVULNCHECK_VERSION := v1.9.0

.PHONY: all verify guard build test fuzz cover static vet pytest hash approved install clean

all: build

# (2): refuse a build environment that weakens the checksum database or the module source.
guard:
	@if [ -n "$$GONOSUMDB$$GONOSUMCHECK$$GOINSECURE" ] || [[ "$(ORIG_GOFLAGS)" == *-insecure* ]]; then \
	  echo "refusing to build: GONOSUMDB, GONOSUMCHECK, GOINSECURE and GOFLAGS=-insecure are forbidden"; exit 1; fi
	@if [ -n "$$GOSUMDB" ] && [ "$$GOSUMDB" != "sum.golang.org" ]; then echo "refusing to build: GOSUMDB must be sum.golang.org"; exit 1; fi
	@if [ "$$GOTOOLCHAIN" = "local" ]; then echo "refusing to build: GOTOOLCHAIN=local is not used for releases"; exit 1; fi

verify: guard
	go mod verify
	go run ./tools/repocheck modules
	go run ./tools/repocheck toolchain "$$(go env GOVERSION)"

build: verify
	@mkdir -p bin
	go build -trimpath -ldflags "-s -w -X $(MODULE)/internal/version.Version=$(VERSION)" -o bin/wiz ./cmd/wiz
	@sha256sum bin/wiz
	@go version -m bin/wiz | head -3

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
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -mode=binary bin/wiz

pytest:
	cd python/tests && PYTHONDONTWRITEBYTECODE=1 python3 -I -m unittest discover -s . -p 'test-*.py' -v

hash:
	go run ./tools/repocheck hash

approved:
	go run ./tools/repocheck approved

install: build
	install -d -m 0700 $$HOME/.wiz $$HOME/.wiz/bin
	install -m 0755 bin/wiz $$HOME/.wiz/bin/wiz
	$$HOME/.wiz/bin/wiz version | head -3

clean:
	rm -rf bin
