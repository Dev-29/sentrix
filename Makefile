SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

GOLANGCI_VERSION    := v2.16.0
GOVULNCHECK_VERSION := v1.11.0
GOLANGCI := bin/golangci-lint-$(GOLANGCI_VERSION)

ENV_FILE := deploy/.env
COMPOSE  := docker compose --env-file $(ENV_FILE) -f deploy/compose.yaml
LOAD_ENV := set -a; source $(ENV_FILE); set +a;

BINARIES  := ./cmd/siem ./cmd/siem-agent
PLATFORMS := linux-amd64 windows-amd64

.PHONY: help
help: ## List the targets
	@awk -F ':.*## ' '/^[a-z0-9-]+:.*## /{printf "%-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: dev-secrets
dev-secrets: ## Generate local credentials in deploy/.env, or add missing ones
	@deploy/secrets.sh

.PHONY: dev-certs
dev-certs: ## Create a certificate for localhost in deploy/certs, and a CA if there is none
	@deploy/certs.sh deploy/certs

$(ENV_FILE):
	@echo "$(ENV_FILE) is missing: run 'make dev-secrets' first" >&2; exit 1

.PHONY: up
up: $(ENV_FILE) ## Start NATS, ClickHouse and PostgreSQL and wait until healthy
	$(COMPOSE) up --detach --wait --wait-timeout 180

.PHONY: down
down: $(ENV_FILE) ## Stop the services and keep their data
	$(COMPOSE) down

.PHONY: migrate
migrate: $(ENV_FILE) build ## Apply database migrations
	@$(LOAD_ENV) bin/siem migrate

.PHONY: serve
serve: $(ENV_FILE) build ## Run the server with the local credentials (CONFIG=file.json for more settings)
	@$(LOAD_ENV) bin/siem serve $(if $(CONFIG),--config "$(CONFIG)")

# The web interface is built again only if something in it has changed.
WEB_SOURCES := $(shell find web/src web/public -type f) web/index.html web/vite.config.ts web/tsconfig.json

web/node_modules/.package-lock.json: web/package.json web/package-lock.json web/.npmrc
	cd web && npm ci --no-audit
	@touch $@

web/dist/index.html: web/node_modules/.package-lock.json $(WEB_SOURCES)
	cd web && npm run --silent build

.PHONY: web
web: web/dist/index.html ## Build the web interface in web/dist, which the binary includes

.PHONY: build
build: web ## Build the web interface, static binaries for this machine and the agent for Windows in bin/
	CGO_ENABLED=0 go build -trimpath -o bin/ $(BINARIES)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o bin/ ./cmd/siem-agent

.PHONY: build-all $(PLATFORMS:%=build-%)
build-all: $(PLATFORMS:%=build-%) ## Build static binaries for Linux and Windows in dist/

$(PLATFORMS:%=build-%): build-%: web
	@mkdir -p dist/$*
	CGO_ENABLED=0 GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) go build -trimpath -o dist/$*/ $(BINARIES)

.PHONY: test
test: ## Run unit tests with the race detector
	go test -race ./...

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null)
RELEASE := dist/sentrix-$(VERSION).tar.gz

.PHONY: release
release: build-all ## Pack the programs, scripts, rules and docs into dist/sentrix-VERSION.tar.gz
	scripts/notices.sh >dist/THIRD_PARTY_LICENSES.txt
	tar --sort=name --owner=0 --group=0 --numeric-owner \
	  --transform 's,^dist/[a-z0-9-]*/,bin/,;s,^dist/,,;s,^,sentrix-$(VERSION)/,' -czf $(RELEASE) \
	  dist/linux-amd64/siem dist/linux-amd64/siem-agent dist/windows-amd64/siem-agent.exe install.sh README.md LICENSE dist/THIRD_PARTY_LICENSES.txt $$(git ls-files deploy docs rules | grep -v "\.go$$")
	cd dist && sha256sum $(notdir $(RELEASE)) | tee $(notdir $(RELEASE)).sha256

FUZZ_TIME ?= 60s

.PHONY: fuzz
# Without the limit, Go spends most of the time on making the inputs it keeps shorter.
fuzz: ## Fuzz every parser at the same time, for 60 seconds each (FUZZ_TIME)
	@pids=(); \
	while IFS=: read -r file target; do \
	  go test -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZ_TIME) -fuzzminimizetime 1s -parallel 2 "./$${file%/*}" 2>&1 | sed "s/^/$$target: /" & pids+=($$!); \
	done < <(grep -rHo --include='*_test.go' '^func Fuzz[A-Za-z0-9]*' internal | sed 's/func //'); \
	failed=0; for pid in $${pids[@]}; do wait $$pid || failed=1; done; exit $$failed

.PHONY: test-integration
test-integration: $(ENV_FILE) ## Run all tests, including those against the running services
	@$(LOAD_ENV) go test -race -count=1 -tags integration ./...

$(GOLANGCI):
	GOBIN=$(CURDIR)/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)
	mv bin/golangci-lint $@

.PHONY: lint
lint: $(GOLANGCI) web/node_modules/.package-lock.json ## Run the linters for Go and for the web interface
	$(GOLANGCI) run ./...
	GOOS=windows $(GOLANGCI) run ./cmd/... ./internal/...
	cd web && npm run --silent lint

.PHONY: vuln
vuln: ## Check dependencies for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	cd web && npm audit

.PHONY: e2e
e2e: build ## Run the end-to-end tests on their own throwaway stack
	go test -count=1 -tags e2e -v ./test/e2e

.PHONY: load
# /tmp is often in memory. Logs and buffers belong on a disk, as on a real host.
load: build ## Run 50 agents at 5,000 lines per second together for 10 minutes (LOAD_AGENTS, LOAD_RATE, LOAD_DURATION)
	TMPDIR=/var/tmp go test -count=1 -tags load -timeout 60m -v ./test/loggen

.PHONY: test-install
test-install: release ## Install the server and agents on fresh machines under KVM, as docs/OPERATIONS.md says and with difficulties
	pwsh -NoProfile -File test/install/windows.ps1
	test/install/docs.sh
	test/install/installer.sh
	test/install/agents.sh
	test/install/auditd.sh
	test/install/web.sh
	test/install/website.sh

.PHONY: test-atomic
test-atomic: release ## Run attacks from Atomic Red Team in an isolated virtual machine, and show which raise an alert
	test/atomic/run.sh

CHAOS_RUNS     ?= 5
CHAOS_PARALLEL ?= 3

.PHONY: chaos
chaos: build ## Break everything at random, 5 times (CHAOS_RUNS), 3 at once (CHAOS_PARALLEL), and check that no line is lost
	CHAOS_RUNS=$(CHAOS_RUNS) go test -count=1 -tags chaos -timeout 60m -parallel $(CHAOS_PARALLEL) -v ./test/chaos ./test/outage
