GO ?= go
export GOWORK := off

.DEFAULT_GOAL := help
.PHONY: help fmt fmt-check tidy vet fix test check vuln integration web web-check

help: ## List targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-z-]+:.*## / { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

fmt: ## Format Go files
	gofmt -w .

fmt-check: ## Check formatting
	@test -z "$$(gofmt -l .)"

tidy: ## Verify module metadata against the published dependencies
	$(GO) mod tidy -diff
	cd event && $(GO) mod tidy -diff
	cd sdk && $(GO) mod tidy -diff

vet: ## Run static analysis
	$(GO) vet ./...
	cd event && $(GO) vet ./...
	cd sdk && $(GO) vet ./...

fix: ## Fail if go fix would change a file (the CI gate)
	@status=0; for dir in . event sdk; do \
		out=$$(cd "$$dir" && $(GO) fix -diff ./...); \
		if [ -n "$$out" ]; then printf '%s\n' "$$out"; status=1; fi; \
	done; exit $$status

test: ## Run randomized race tests
	$(GO) test -race -shuffle=on -count=1 ./...
	cd event && $(GO) test -race -shuffle=on -count=1 ./...
	cd sdk && $(GO) test -race -shuffle=on -count=1 ./...

integration: ## Run the PostgreSQL integration tests in Docker
	sh integration.sh

web: ## Build the web console into web/dist, a static site deployed apart from coffer
	cd web && pnpm install --frozen-lockfile && pnpm build

web-check: ## Lint, type check, test and build the web console
	cd web && pnpm install --frozen-lockfile && pnpm lint && pnpm types:check && pnpm test && pnpm build

vuln: ## Scan for reachable vulnerabilities
	govulncheck ./...

check: fmt-check tidy vet fix test integration ## Run the repository checks
