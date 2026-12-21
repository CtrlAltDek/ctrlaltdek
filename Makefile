# CtrlAltDek developer tasks. Everything here is optional sugar over plain go/node/docker commands.
GO        ?= go
DOCKER    ?= docker
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT    ?= $(shell git rev-parse HEAD 2>/dev/null)
LDFLAGS   := -s -w -X github.com/ctrlaltdek/ctrlaltdek/internal/version.Version=$(VERSION) -X github.com/ctrlaltdek/ctrlaltdek/internal/version.Commit=$(COMMIT)
TOOLS     ?= $(HOME)/go/bin

.PHONY: build build-apex-trial test test-race lint vuln secrets web-test e2e keyring bench run check clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/ctrlaltdek ./cmd/ctrlaltdek
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o bin/cadbench ./cmd/cadbench

# Explicit opt-in; this does not imply production verification.
build-apex-trial:
	CGO_ENABLED=0 $(GO) build -tags cad_apex_experimental_trial -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/ctrlaltdek-apex-trial ./cmd/ctrlaltdek

test:
	$(GO) test -count=1 ./...

# The race detector needs a 48-bit VMA (x86_64, most arm64 servers); it does not run on the development Pi.
test-race:
	$(GO) test -race -count=1 ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "gofmt needed" && exit 1)
	$(GO) vet ./...
	$(TOOLS)/staticcheck ./...

vuln:
	$(TOOLS)/govulncheck ./...

secrets:
	$(TOOLS)/gitleaks git . --no-banner --redact

web-test:
	node --test web/test/*.test.mjs

e2e:
	DOCKER="$(DOCKER)" ./scripts/container.sh e2e

keyring:
	DOCKER="$(DOCKER)" ./scripts/container.sh keyring debian
	DOCKER="$(DOCKER)" ./scripts/container.sh keyring ubuntu

bench: build
	./bin/cadbench --bin bin/ctrlaltdek --sources 50 --out bench-out

run: build
	./bin/ctrlaltdek serve

check: lint test web-test vuln secrets

clean:
	rm -rf bin bench-out
