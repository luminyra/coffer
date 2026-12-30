GO ?= go
export GOWORK := off

.DEFAULT_GOAL := help
.PHONY: help fmt fmt-check tidy vet fix test check vuln integration

help: ## List targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-z-]+:.*## / { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

fmt: ## Format Go files
	gofmt -w .

fmt-check: ## Check formatting
	@files="$$(gofmt -l .)" || exit 1; \
	test -z "$$files" || { echo "Run gofmt on:"; echo "$$files"; exit 1; }

tidy: ## Verify module metadata against the published dependencies
	$(GO) mod tidy -diff
	cd event && $(GO) mod tidy -diff
	cd sdk/go && $(GO) mod tidy -diff

vet: ## Run static analysis
	$(GO) vet ./...
	cd event && $(GO) vet ./...
	cd sdk/go && $(GO) vet ./...

fix: ## Fail if go fix would change a file (the CI gate)
	@status=0; for dir in . event sdk/go; do \
		out=$$(cd "$$dir" && $(GO) fix -diff ./...) || status=1; \
		if [ -n "$$out" ]; then printf '%s\n' "$$out"; status=1; fi; \
	done; exit $$status

test: ## Run randomized race tests
	$(GO) test -race -shuffle=on -count=1 ./...
	cd event && $(GO) test -race -shuffle=on -count=1 ./...
	cd sdk/go && $(GO) test -race -shuffle=on -count=1 ./...

integration: ## Run the PostgreSQL integration tests in Docker
	sh integration.sh

vuln: ## Scan for reachable vulnerabilities
	govulncheck ./...

check: fmt-check tidy vet fix test integration ## Run the repository checks
