# Moat tasks. Must work with GNU Make 3.81 (the macOS default) and 4.x (Linux), and with BSD and GNU userlands:
# no .ONESHELL, no sed -i, readlink -f, date -d or grep -P in recipes.

CARGO ?= cargo
# Clippy runs once per target, so code behind #[cfg(target_os = "...")] is checked for Linux and for macOS on
# either system. Each target must be listed in rust-toolchain.toml. Some crates compile C (aws-lc-sys), for which there
# is no compiler for the other system. Clippy never links, so one that does nothing (true) is enough.
LINT_TARGETS ?= x86_64-unknown-linux-gnu aarch64-apple-darwin

.DEFAULT_GOAL := help
.PHONY: help bootstrap build test lint lint-versions lint-fmt lint-clippy fmt check clean

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  %-12s %s\n", $$1, $$2}'

bootstrap: ## Download the crates in Cargo.lock
	$(CARGO) fetch --locked

build: ## Build all crates
	$(CARGO) build --workspace --locked

test: ## Run all tests
	$(CARGO) test --workspace --locked

lint: lint-versions lint-fmt lint-clippy ## Pinned versions agree, cargo fmt --check, clippy for Linux and macOS

# The Rust version is written down three times: rust-toolchain.toml (what rustup uses), mise.toml (what mise
# installs) and rust-version in Cargo.toml (its minor version).
lint-versions:
	@toolchain=$$(sed -n 's/^channel = "\(.*\)"$$/\1/p' rust-toolchain.toml); \
	mise=$$(sed -n 's/^rust = { version = "\([^"]*\)".*/\1/p' mise.toml); \
	msrv=$$(sed -n 's/^rust-version = "\(.*\)"$$/\1/p' Cargo.toml); \
	if [ -z "$$toolchain" ] || [ "$$toolchain" != "$$mise" ] || [ "$${toolchain%.*}" != "$$msrv" ]; then \
		echo "Rust versions differ: rust-toolchain.toml $$toolchain, mise.toml $$mise, Cargo.toml rust-version $$msrv" >&2; \
		exit 1; \
	fi

lint-fmt:
	$(CARGO) fmt --all --check

lint-clippy:
	@set -e; host=$$(rustc -vV | sed -n 's/^host: //p'); for target in $(LINT_TARGETS); do \
		echo "$(CARGO) clippy --target $$target"; \
		if [ "$$target" != "$$host" ]; then \
			name=$$(echo "$$target" | tr - _); export "CC_$$name=true" "AR_$$name=true"; \
		fi; \
		$(CARGO) clippy --workspace --all-targets --locked --target $$target -- -D warnings; \
	done

fmt: ## Format the code
	$(CARGO) fmt --all

check: lint test build ## Lint, tests and build: run before you say work is done

clean: ## Remove build output
	$(CARGO) clean
