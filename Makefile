# Copyright The prometheus-mcp-fleet Authors.
# SPDX-License-Identifier: Apache-2.0

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

MODULE      := github.com/jacoknapp/prometheus-mcp-fleet
BIN_DIR     := bin
TOOL_DIR    := $(CURDIR)/.tools
COMPONENTS  := hub spoke

# Read golangci-lint's version out of the CI workflow rather than pinning it
# twice. A linter that disagrees with CI is worse than no local linter: it
# reports clean and the push fails anyway, which is how several rounds of
# gosec, errcheck and revive findings reached main unseen -- the binary that
# happened to be on PATH was older than the module's own Go version and
# panicked instead of reporting. renovate updates the workflow; this follows.
GOLANGCI_LINT_VERSION := $(shell sed -n 's/^ *GOLANGCI_LINT_VERSION: *"\(.*\)"/\1/p' .github/workflows/ci.yml)
GOLANGCI_LINT := $(TOOL_DIR)/golangci-lint

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
# SOURCE_DATE_EPOCH keeps rebuilds byte-identical; see docs/development.md.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --pretty=%ct 2>/dev/null || date -u +%s)
DATE    ?= $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(MODULE)/internal/version.Version=$(VERSION) \
	-X $(MODULE)/internal/version.Commit=$(COMMIT) \
	-X $(MODULE)/internal/version.Date=$(DATE)

GO_BUILD_FLAGS := -trimpath -ldflags '$(LDFLAGS)'

REGISTRY   ?= ghcr.io/jacoknapp/prometheus-mcp-fleet
PLATFORMS  ?= linux/amd64,linux/arm64
COVER_FILE := coverage.out

##@ General

.PHONY: help
help: ## Show this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)

##@ Build

.PHONY: build
build: $(addprefix build-,$(COMPONENTS)) ## Build every binary into ./bin.

.PHONY: build-%
build-%: ## Build a single component, e.g. `make build-hub`.
	CGO_ENABLED=0 go build $(GO_BUILD_FLAGS) -o $(BIN_DIR)/$* ./cmd/$*

.PHONY: install
install: ## Install both binaries into GOBIN.
	CGO_ENABLED=0 go install $(GO_BUILD_FLAGS) ./cmd/...

.PHONY: clean
clean: ## Remove build and coverage artifacts.
	rm -rf $(BIN_DIR) dist $(COVER_FILE) coverage.html

##@ Code generation

.PHONY: generate
generate: proto ## Run every generator.

.PHONY: proto
proto: ## Regenerate protobuf/gRPC code from api/proto.
	buf lint
	buf generate
	gofmt -w internal/gen

.PHONY: proto-breaking
proto-breaking: ## Fail if the wire contract broke against origin/main.
	buf breaking --against '.git#branch=origin/main'

##@ Quality

.PHONY: fmt
# Include new sources and ignore deleted paths while reviewing a working tree.
GO_SOURCES := $(filter-out internal/gen/%,$(wildcard $(shell git ls-files --cached --others --exclude-standard '*.go')))

fmt: ## Format all Go source.
	gofmt -w $(GO_SOURCES)

.PHONY: fmt-check
fmt-check: ## Fail if any Go source is unformatted.
	@out=$$(gofmt -l $(GO_SOURCES)); \
	if [ -n "$$out" ]; then echo "unformatted files:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet.
	go vet ./...

$(GOLANGCI_LINT):
	@test -n "$(GOLANGCI_LINT_VERSION)" || { \
		echo "could not read GOLANGCI_LINT_VERSION from .github/workflows/ci.yml" >&2; exit 1; }
	@echo "installing golangci-lint $(GOLANGCI_LINT_VERSION) into $(TOOL_DIR)"
	@GOBIN=$(TOOL_DIR) go install \
		github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

.PHONY: lint
lint: $(GOLANGCI_LINT) ## Run golangci-lint, pinned to the version CI uses.
	@installed=$$($(GOLANGCI_LINT) version --short 2>/dev/null || echo none); \
	want="$(patsubst v%,%,$(GOLANGCI_LINT_VERSION))"; \
	if [ "$$installed" != "$$want" ]; then \
		echo "re-installing golangci-lint: have $$installed, want $$want"; \
		GOBIN=$(TOOL_DIR) go install \
			github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION); \
	fi
	$(GOLANGCI_LINT) run --timeout=5m

.PHONY: tools-clean
tools-clean: ## Remove the pinned tool binaries.
	rm -rf $(TOOL_DIR)

.PHONY: test
test: ## Run unit tests with the race detector.
	go test -race -covermode=atomic -coverprofile=$(COVER_FILE) ./...
	./hack/check-coverage.sh $(COVER_FILE)

.PHONY: test-short
test-short: ## Run fast unit tests only.
	go test -short ./...

.PHONY: cover
cover: test ## Show per-package coverage.
	go tool cover -func=$(COVER_FILE) | tail -40

.PHONY: cover-html
cover-html: test ## Write an HTML coverage report.
	go tool cover -html=$(COVER_FILE) -o coverage.html

.PHONY: fuzz
fuzz: ## Run every fuzz target briefly.
	@for pkg in $$(go list ./... ); do \
		for fn in $$(go test -list 'Fuzz.*' $$pkg 2>/dev/null | grep '^Fuzz' || true); do \
			echo "==> $$pkg $$fn"; go test -run '^$$' -fuzz "^$$fn$$" -fuzztime=30s $$pkg; \
		done; \
	done

.PHONY: deadcode
deadcode: ## Fail on production functions unreachable from either binary unless reviewed.
	./hack/check-deadcode.sh

MUTATION_WORKERS ?= 4

.PHONY: mutate
mutate: ## Mutation-test handwritten Go code against hack/mutation-baseline.txt.
	MUTATION_WORKERS=$(MUTATION_WORKERS) ./hack/mutation.sh $(MUTATION_PACKAGES)

.PHONY: mutation
mutation: mutate ## Deprecated alias for `mutate`.

.PHONY: mutate-deep
mutate-deep: ## Second-opinion run with a wider mutator set; noisy, not a gate.
	# go-mutesting also removes statements and whole branches, which Gremlins
	# does not do at all. That catches a class Gremlins is blind to -- a test
	# that ranges over a slice it never asserts is non-empty passes just as
	# happily when the slice is empty -- at the cost of many more equivalent
	# mutants. Read the output, do not threshold it. Writes report.json.
	go run github.com/avito-tech/go-mutesting/cmd/go-mutesting@latest \
		$(if $(MUTATION_PACKAGES),$(MUTATION_PACKAGES),./internal/...)

.PHONY: vuln
vuln: ## Check dependencies for known vulnerabilities.
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

.PHONY: tidy
tidy: ## Tidy and verify go.mod.
	go mod tidy
	go mod verify

.PHONY: check
check: fmt-check vet lint deadcode test ## Everything CI runs on a pull request.

##@ Container images

.PHONY: image-%
image-%: ## Build a single component image locally, e.g. `make image-hub`.
	docker build \
		--build-arg COMPONENT=$* \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) \
		-t $(REGISTRY)/$*:$(VERSION) -f Dockerfile .

.PHONY: images
images: $(addprefix image-,$(COMPONENTS)) ## Build every component image locally.

##@ Helm

.PHONY: helm-lint
helm-lint: ## Lint both charts against every ci/ values file.
	# Deliberately no bare `helm lint --strict <chart>`. The spoke's
	# values.schema.json marks cluster.id, hub.endpoints and hub.apiUrl as
	# required with no defaults -- that is the guard stopping a hundred clusters
	# from silently sharing one identity -- so a defaults-only lint can only
	# ever fail. ci/*.yaml holds the renderable shapes, and `ct lint` uses the
	# same files.
	@set -e; for chart in charts/*/; do \
		echo "==> $$chart"; \
		found=0; \
		for values in "$$chart"ci/*.yaml; do \
			[ -e "$$values" ] || continue; \
			found=1; \
			echo "    values: $$values"; \
			helm lint --strict "$$chart" -f "$$values"; \
		done; \
		if [ "$$found" -eq 0 ]; then \
			echo "$$chart has no ci/*.yaml; every chart must ship at least one"; \
			exit 1; \
		fi; \
	done

.PHONY: helm-template
helm-template: ## Render both charts against every ci/ values file.
	# NOT `helm template <chart>` with no values: cluster.id, hub.endpoints and
	# hub.apiUrl are `required` in the spoke's values.schema.json and deliberately
	# have no default, so a bare render can only ever fail. ci/*-values.yaml is
	# where the renderable shapes live, and chart-testing lints the same files.
	@set -e; for chart in charts/*/; do \
		for values in "$$chart"ci/*.yaml; do \
			helm template test "$$chart" -f "$$values" >/dev/null; \
			echo "ok $$values"; \
		done; \
	done

.PHONY: helm-unittest helm-unittest-guards
helm-unittest: ## Run helm-unittest suites.
	helm unittest charts/prometheus-mcp-hub charts/prometheus-mcp-spoke
	$(MAKE) helm-unittest-guards

helm-unittest-guards:
	# Guards that sit BEHIND values.schema.json: the schema rejects these inputs
	# first, so the `fail` in _helpers.tpl is only reachable with
	# --skip-schema-validation -- which is a real flag operators pass.
	@for chart in charts/prometheus-mcp-hub charts/prometheus-mcp-spoke; do \
		helm unittest --skip-schema-validation \
			-f 'tests/skip-schema-validation/*_test.yaml' "$$chart"; \
	done

.PHONY: helm-docs
helm-docs: ## Regenerate chart READMEs from values.yaml.
	# These are helm-docs' own defaults, spelled out so this target and the
	# `helm-docs (verify only)` job in .github/workflows/chart.yml, which passes
	# them explicitly, cannot drift into producing different files.
	helm-docs --chart-search-root=charts \
		--values-file=values.yaml \
		--output-file=README.md \
		--template-files=README.md.gotmpl

##@ End to end

.PHONY: e2e
e2e: ## Run the kind-based end-to-end suite (needs kind + docker).
	go test -tags e2e -timeout 40m ./test/e2e/...
