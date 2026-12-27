# The image for working on Moat with an agent in Moat: the image `base` with everything that `make check`, `make
# advisories` and `make test-web` need. `make dev-image` builds it into target/dev-image, for the processor of this
# machine, and docs/development.md says how to use it. Nobody publishes it.
#
# There is no agent in it, as in `base`: Moat installs the version that you want (docs/setup.md). Nor is there anything
# for microVMs, because there are none in a microVM.
#
# It is built from the root of the repository, because the versions of the tools are those of the repository.

# BASE_IMAGE in crates/moatvm-session/src/session.rs
FROM ghcr.io/moatvm/base:20261227-2@sha256:f72a3ddaff08636c7ea89b5bb088539cf6ea9bae4905e4e64f074f7b4514224f

USER root
# cmake: aws-lc-sys, on some processors. chromium: make test-web. shellcheck: the scripts in deploy/.
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium cmake shellcheck \
    && rm -rf /var/lib/apt/lists/*

USER agent
# Only what decides about the tools, so that a change of the code does not build them again.
COPY --chown=agent:agent Makefile rust-toolchain.toml /tmp/moat/
COPY --chown=agent:agent deploy/versions.env deploy/build-mke2fs.sh deploy/mke2fs.patch /tmp/moat/deploy/
WORKDIR /tmp/moat
ENV PATH=/home/agent/.cargo/bin:$PATH
RUN . deploy/versions.env \
    && case $(uname -m) in \
        x86_64) sha256=$RUSTUP_SHA256 ;; \
        aarch64) sha256=$RUSTUP_SHA256_AARCH64 ;; \
        *) echo "no rustup for $(uname -m)" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$(uname -m)-unknown-linux-gnu/rustup-init" \
    && echo "$sha256  /tmp/rustup-init" | sha256sum -c --quiet \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y -q --no-modify-path --profile minimal --default-toolchain none \
    && rm /tmp/rustup-init \
    && rustup toolchain install
# cargo-deny and mke2fs, where the Makefile looks for them.
RUN make tools && rm -rf ~/.cargo/registry

WORKDIR /work
