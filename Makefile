.PHONY: help check fmt fmt-fix lint test test-nostd build release bench docker audit clean

CARGO ?= cargo

help: ## Show available CAPLOCK developer targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

check: ## Type-check all 6 workspace crates
	$(CARGO) check --workspace --all-targets

fmt: ## Check Rust formatting across workspace
	$(CARGO) fmt --all -- --check

fmt-fix: ## Format all Rust source files
	$(CARGO) fmt --all

lint: ## Run Clippy with -D warnings across all targets
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test-nostd: ## Verify intentseal-verify compiles & passes tests under #![no_std] + alloc
	$(CARGO) check -p intentseal-verify --no-default-features
	$(CARGO) test -p intentseal-verify --no-default-features

test: test-nostd ## Run full workspace test suite
	$(CARGO) test --workspace

build: ## Build debug caplock CLI binary
	$(CARGO) build -p caplock-cli --bin caplock

release: ## Build optimized release caplock binary
	$(CARGO) build --release -p caplock-cli --bin caplock

bench: release ## Run built-in release latency & live loopback proxy benchmarks
	./target/release/caplock bench --no-color

audit: ## Run cargo-audit and cargo-deny checks (if installed)
	$(CARGO) audit
	$(CARGO) deny check advisories licenses bans sources

docker: ## Build minimal multi-stage caplock proxy container
	docker build -t caplock-proxy:local .

clean: ## Remove build artifacts
	$(CARGO) clean
