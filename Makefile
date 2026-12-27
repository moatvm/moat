# Moat tasks. Must work with GNU Make 3.81 (the macOS default) and 4.x (Linux), and with BSD and GNU userlands:
# no .ONESHELL, no sed -i, readlink -f, date -d or grep -P in recipes.

CARGO ?= cargo
# Clippy runs once per target, so code behind #[cfg(target_os = "...")] is checked for Linux and for macOS on
# either system. Each target must be listed in rust-toolchain.toml. Some crates compile C (aws-lc-sys), for which there
# is no compiler for the other system. Clippy never links, so one that does nothing (true) is enough.
LINT_TARGETS ?= x86_64-unknown-linux-gnu aarch64-apple-darwin
# Checks the crates in Cargo.lock (deny.toml). Built from crates.io on first use, each version into its own directory.
CARGO_DENY_VERSION = 0.22.3
TOOLS ?= $(HOME)/.cache/moat/tools
CARGO_DENY = $(TOOLS)/cargo-deny-$(CARGO_DENY_VERSION)/bin/cargo-deny
# Where the pinned Firecracker, guest kernel and mke2fs go. The tests with microVMs also work in there.
ARTIFACTS ?= $(HOME)/.cache/moat/artifacts
# What runs the test binaries of test-root, test-vm and test-red-team. Cargo itself runs as you.
AS_ROOT ?= sudo -E

# moat-init is linked statically: the image it runs in may have no C library, or another one.
# The VM has the processor of the host, which macOS calls arm64.
INIT_TARGET ?= $(patsubst arm64,aarch64,$(shell uname -m))-unknown-linux-musl
# Where dist puts the program and everything it needs. `moat` looks for lib/moat next to the directory it is in.
DIST ?= target/dist
RELEASE_FILES ?= target/release-files
# Where image leaves the image base, from which the tests make theirs.
TEST_IMAGE ?= target/test-image
# Where dev-image leaves the image for working on Moat in Moat.
DEV_IMAGE ?= target/dev-image
# Where `sudo make install` puts it. All directories up to / have to be root's.
PREFIX ?= /usr/local
# Where the commits that signoff checks begin.
BASE ?= origin/main
# For test-init-vm; the kernel has no default.
FIRECRACKER ?= $(shell command -v firecracker)
BUSYBOX ?= $(shell command -v busybox)

.DEFAULT_GOAL := help
.PHONY: help bootstrap build build-init image dev-image tools mke2fs dist web release release-sign release-crates install uninstall installed test test-root test-vm \
	test-init-vm test-vmd test-session test-red-team test-sleep test-web lint lint-versions lint-fmt lint-clippy \
	lint-docs lint-deps advisories fmt check signoff clean

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  %-13s %s\n", $$1, $$2}'

bootstrap: ## Download the crates in Cargo.lock
	$(CARGO) fetch --locked

build: ## Build all crates
	$(CARGO) build --workspace --locked

# The linker of macOS knows nothing of Linux; the one that comes with Rust does.
ifeq ($(shell uname -s),Darwin)
build-init: export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = rust-lld
build-init: export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = rust-lld
endif

build-init: ## Build moat-init, the static binary that is PID 1 in the VM
	$(CARGO) build --release --locked -p moatvm-init --target $(INIT_TARGET)

image: ## Build the image base for the tests, or to try a change of it (needs docker or podman)
	deploy/build-image.sh "$(TEST_IMAGE)"

dev-image: ## Build the image for working on Moat in Moat (docs/development.md; needs docker or podman)
	deploy/build-image.sh "$(DEV_IMAGE)" dev

mke2fs: ## Build the pinned mke2fs, which makes the root file systems
	deploy/build-mke2fs.sh "$(ARTIFACTS)"

dist: build-init mke2fs ## Build moat with all it needs for `moat run`, into target/dist
	$(CARGO) build --release --locked -p moatvm
	deploy/kernel/build.sh "$(ARTIFACTS)"
	mkdir -p "$(DIST)/bin" "$(DIST)/lib/moat"
	install -m 755 target/release/moat "$(DIST)/bin/moat"
	install -m 755 "target/$(INIT_TARGET)/release/moat-init" "$(ARTIFACTS)/mke2fs" "$(DIST)/lib/moat/"
ifeq ($(shell uname -s),Darwin)
	deploy/macos/sign.sh "$(DIST)/bin/moat"
	@set -e; . deploy/versions.env; \
	install -m 644 "$(ARTIFACTS)/vmlinux-$$KERNEL_VERSION-$$KERNEL_BUILD-aarch64" "$(DIST)/lib/moat/vmlinux"
else
	$(CARGO) build --release --locked -p moatvm-vmd
	deploy/fetch-firecracker.sh "$(ARTIFACTS)"
	install -m 755 target/release/moat-vmd "$(ARTIFACTS)/firecracker" "$(ARTIFACTS)/jailer" "$(DIST)/lib/moat/"
	@set -e; . deploy/versions.env; \
	install -m 644 "$(ARTIFACTS)/vmlinux-$$KERNEL_VERSION-$$KERNEL_BUILD" "$(DIST)/lib/moat/vmlinux"
	mkdir -p "$(DIST)/licenses/firecracker"
	install -m 644 "$(ARTIFACTS)"/firecracker-licenses/* "$(DIST)/licenses/firecracker/"
endif
	@echo "$(DIST)/bin/moat"

web: ## Build moat-web, the optional program behind `moat web`, next to moat in target/dist
	$(CARGO) build --release --locked -p moatvm-web
	mkdir -p "$(DIST)/bin"
	install -m 755 target/release/moat-web "$(DIST)/bin/moat-web"

release: ## Build the bundle of a release for this system from the commit, into target/release-files (docs/release.md)
	ARTIFACTS="$(ARTIFACTS)" deploy/release/build.sh "$(RELEASE_FILES)"

release-sign: ## Write and sign SHA256SUMS for the files of all systems in target/release-files
	deploy/release/sign.sh "$(RELEASE_FILES)"

# What crates.io would get, built from exactly that. Uploads nothing: deploy/release/publish-crates.sh does.
release-crates: ## Check that the crates can be published
	$(CARGO) package --workspace --exclude moatvm-init --locked

# Builds nothing, because it runs as root.
install: ## Install what dist has made, on Linux with the service moat-vmd: sudo make install [PREFIX=/usr/local]
	deploy/install.sh install "$(DIST)" "$(PREFIX)"

uninstall: ## Remove it again: sudo make uninstall [PREFIX=/usr/local]
	deploy/install.sh uninstall "$(PREFIX)"

# The tests use the service that is installed. It has to be the one from this directory. On macOS there is none.
installed: dist
ifneq ($(shell uname -s),Darwin)
	@for file in moat-vmd firecracker jailer vmlinux; do \
		cmp -s "$(DIST)/lib/moat/$$file" "$(PREFIX)/lib/moat/$$file" || \
		{ echo "$(PREFIX)/lib/moat/$$file is not the one that was just built: sudo make install" >&2; exit 1; }; \
	done
endif

test: mke2fs ## Run all tests
	MOAT_TEST_ARTIFACTS="$(ARTIFACTS)" $(CARGO) test --workspace --locked

test-root test-vm test-red-team: export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER = $(AS_ROOT)

# On macOS a program that starts VMs has to be signed, and needs no root.
test-vm test-session: export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER = $(CURDIR)/deploy/macos/run-signed.sh

test-root: ## Firewall and network tests, on Linux as root (AS_ROOT=env if you are root)
	$(CARGO) test -p moatvm-vm --lib --locked -- --ignored

# One at a time: a test looks at what a VM leaves behind, under a name that the next VM gets.
test-vm: mke2fs ## Tests with real microVMs, on Linux with KVM as root or on macOS; builds the guest kernel once
ifeq ($(shell uname -s),Darwin)
	deploy/kernel/build.sh "$(ARTIFACTS)"
	MOAT_TEST_ARTIFACTS="$(ARTIFACTS)" $(CARGO) test -p moatvm-vm --test macos --locked
else
	deploy/fetch-firecracker.sh "$(ARTIFACTS)"
	deploy/kernel/build.sh "$(ARTIFACTS)"
	MOAT_TEST_ARTIFACTS="$(ARTIFACTS)" $(CARGO) test -p moatvm-vm --test microvm --locked -- --ignored --test-threads=1
endif

# As you, who have to be in the group moat.
test-vmd: installed ## Attacks on the installed moat-vmd by a user without root, on Linux with KVM
	$(CARGO) test -p moatvm-vmd --test attacks --locked -- --ignored --test-threads=1

# The parts together, and the real services at the other end of the proxy. As you, except for what stops the service.
test-session: installed image ## Tests of whole sessions against npm, GitHub and Anthropic, on Linux with KVM and moat-vmd or on macOS
	MOAT_AS_ROOT="$(AS_ROOT)" MOAT_TEST_IMAGE="$(CURDIR)/$(TEST_IMAGE)" \
	MOAT_LIB_DIR="$(CURDIR)/$(DIST)/lib/moat" MOAT_STATE_DIR="$(ARTIFACTS)/sessions" MOAT="$(CURDIR)/$(DIST)/bin/moat" \
	$(CARGO) test -p moatvm --test session --locked -- --ignored --test-threads=1

# No internet and no key: what the attacks could reach is in network namespaces of the tests.
test-red-team: installed image ## Attacks from inside of whole sessions, all of which have to fail, on Linux with KVM as root or on macOS
	MOAT_TEST_IMAGE="$(CURDIR)/$(TEST_IMAGE)" \
	MOAT_LIB_DIR="$(CURDIR)/$(DIST)/lib/moat" MOAT_STATE_DIR="$(ARTIFACTS)/sessions" MOAT="$(CURDIR)/$(DIST)/bin/moat" \
	$(CARGO) test -p moatvm --test red_team --locked -- --ignored --test-threads=1

# Not one of the others: somebody has to put the Mac to sleep.
test-sleep: dist ## What a session does when the Mac sleeps, on macOS: says when to put it to sleep
	MOAT_LIB_DIR="$(CURDIR)/$(DIST)/lib/moat" MOAT_STATE_DIR="$(ARTIFACTS)/sessions" MOAT="$(CURDIR)/$(DIST)/bin/moat" \
	$(CARGO) test -p moatvm --test sleep --locked -- --ignored --nocapture

# The page of moat-web, with a session that is made up. No VM and no Node.
test-web: ## Tests of `moat web` in a real browser: Chromium or Chrome, or MOAT_TEST_BROWSER=<program>
	$(CARGO) test -p moatvm-web --test web --locked -- --ignored browser::

# Unprivileged: in a user and network namespace of its own the test may have a tap device. On Debian
# mkfs.ext4 is in /usr/sbin, which is not in the PATH of a normal user.
test-init-vm: build-init ## Test moat-init in a microVM (Linux, KVM): KERNEL=vmlinux [FIRECRACKER=] [BUSYBOX=], static
	@test -n "$(KERNEL)" || { echo "KERNEL is not set: the path of a guest kernel (vmlinux)" >&2; exit 1; }
	$(CARGO) build --release --locked -p moatvm-init --target $(INIT_TARGET) --example vsock_probe
	$(CARGO) test --locked -p moatvm-init --test microvm --no-run
	MOAT_KERNEL="$(KERNEL)" MOAT_FIRECRACKER="$(FIRECRACKER)" MOAT_BUSYBOX="$(BUSYBOX)" \
	MOAT_INIT="$(CURDIR)/target/$(INIT_TARGET)/release/moat-init" \
	MOAT_VSOCK_PROBE="$(CURDIR)/target/$(INIT_TARGET)/release/examples/vsock_probe" \
	PATH="$$PATH:/usr/sbin:/sbin" \
	unshare --user --map-root-user --net sh -ec 'ip link set lo up; \
		ip tuntap add tap0 mode tap; ip addr add 198.18.0.1/30 dev tap0; ip link set tap0 up; \
		$(CARGO) test --locked -p moatvm-init --test microvm -- --ignored --nocapture --test-threads=1'

lint: lint-versions lint-fmt lint-clippy lint-docs lint-deps ## Rust versions, format, clippy, doc comments, dependencies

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

# Begins a loop over LINT_TARGETS. Some crates compile C in their build scripts, and there is no compiler for the other
# system. Clippy and rustdoc never link, so for a target that is not this machine a compiler that does nothing (true) is
# enough.
FOR_LINT_TARGETS = set -e; host=$$(rustc -vV | sed -n 's/^host: //p'); for target in $(LINT_TARGETS); do \
	if [ "$$target" != "$$host" ]; then \
		name=$$(echo "$$target" | tr - _); export "CC_$$name=true" "AR_$$name=true"; \
	fi

# Which lints: Cargo.toml, and clippy.toml for tests.
lint-clippy:
	@$(FOR_LINT_TARGETS); \
		echo "$(CARGO) clippy --target $$target"; \
		$(CARGO) clippy --workspace --all-targets --locked --target $$target -- -D warnings; \
	done

# Finds broken links in doc comments, also in those of private items.
lint-docs:
	@export RUSTDOCFLAGS="-D warnings"; $(FOR_LINT_TARGETS); \
		echo "$(CARGO) doc --target $$target"; \
		$(CARGO) doc --workspace --no-deps --document-private-items --locked --target $$target; \
	done

# Not into ~/.cargo/bin, where you may have another version.
$(CARGO_DENY):
	$(CARGO) install --locked --version $(CARGO_DENY_VERSION) --root "$(TOOLS)/cargo-deny-$(CARGO_DENY_VERSION)" cargo-deny

lint-deps: $(CARGO_DENY)
	"$(CARGO_DENY)" --locked check bans licenses sources

# So that the image for working on Moat has them already.
tools: $(CARGO_DENY) mke2fs ## Build the pinned tools that lint and test use

# Not part of lint: it needs the network, and what it finds changes without a change here.
advisories: $(CARGO_DENY) ## Look for known vulnerabilities in the crates of Cargo.lock (needs the network)
	"$(CARGO_DENY)" --locked check advisories

fmt: ## Format the code
	$(CARGO) fmt --all

check: lint test build ## Lint, tests and build: run before you say work is done

signoff: ## Check that all commits since BASE (origin/main) are signed off, as CI does for a pull request
	.github/scripts/check-signoff.sh "$(BASE)"

clean: ## Remove build output
	$(CARGO) clean
