# The images of `moat run`: `base` for a shell and for programs without an agent, `claude` with Claude Code, `codex` with
# Codex. `make images` builds them.
#
# They are ordinary OCI images without anything of Moat in them. moat-init, the session's certificate authority and the
# workspace come in when a session starts (docs/run.md). An image of your own can be FROM localhost/moat-base or one of
# the others, or anything else with Git 2.28 or newer, a shell and the program in PATH (docs/agents.md).

# node:24-trixie-slim
FROM docker.io/library/node@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS base

# push-base.sh says the tag of the image here, so that one with a new tag gets the packages that Debian has at that time.
# Otherwise they would come from Docker's cache, without the latest security updates.
ARG PACKAGES_OF=
RUN : "packages of ${PACKAGES_OF}" \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl file git jq less patch pkg-config procps python3 python3-pip python3-venv \
        ripgrep unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*

# The image's own user is called node. Claude Code does not run without permission prompts as root.
RUN userdel -r node \
    && useradd -m -u 1000 -s /bin/bash agent \
    && install -d -o agent -g agent /work

# Where the source of the Debian packages is, which are here as Debian has made them: a line for each source package, also
# for those that a program was built with and has parts of, such as the crates in ripgrep.
RUN mkdir /usr/share/doc/moat-base \
    && { dpkg-query -W -f '${source:Package} ${source:Version}\n' \
        && sed -n 's/^[A-Za-z-]*Built-Using: //p' /var/lib/dpkg/status | tr ',' '\n' \
            | sed -n 's/^ *\([^ ]*\) (= \([^)]*\))$/\1 \2/p'; } | sort -u \
        | awk 'BEGIN { print "# The source packages of the Debian packages in this image: name, version, where they are" } \
            { version = $2; gsub(/:/, "%3A", version); gsub(/\+/, "%2B", version); \
              print $1, $2, "https://snapshot.debian.org/package/" $1 "/" version "/" }' \
        >/usr/share/doc/moat-base/sources

LABEL org.opencontainers.image.source="https://github.com/moatvm/moat" \
      org.opencontainers.image.description="Debian with Git, Node, Python and a C compiler, for agents in Moat. Where the \
source of its Debian packages is says /usr/share/doc/moat-base/sources"

ENV LANG=C.UTF-8
USER agent
WORKDIR /work
CMD ["bash"]

# The agents are the unmodified packages from npm. The registry does not let anybody change a published version.
FROM base AS claude
ARG CLAUDE_CODE_VERSION=2.1.352
USER root
RUN npm install -g --no-fund --no-audit "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && npm cache clean --force \
    && claude --version
USER agent
CMD ["claude"]

FROM base AS codex
ARG CODEX_VERSION=0.180.0
USER root
RUN npm install -g --no-fund --no-audit "@openai/codex@${CODEX_VERSION}" \
    && npm cache clean --force \
    && codex --version
USER agent
CMD ["codex"]
