# The image for `moat run claude`: Claude Code and what it needs to work on a project. `make image-claude` builds it.
#
# It is an ordinary OCI image without anything of Moat in it. moat-init, the session's certificate authority and the
# workspace come in when a session starts (docs/run.md). An image of your own needs Git 2.28 or newer, a shell, the
# agent in PATH, and a user that is not root.

# node:24-trixie-slim
FROM docker.io/library/node@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl file git jq less patch pkg-config procps python3 python3-pip python3-venv \
        ripgrep unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*

# The unmodified package from npm. The registry does not let anybody change a published version.
ARG CLAUDE_CODE_VERSION=2.1.352
RUN npm install -g --no-fund --no-audit "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && npm cache clean --force \
    && claude --version

# The image's own user is called node. Claude Code does not run without permission prompts as root.
RUN userdel -r node \
    && useradd -m -u 1000 -s /bin/bash agent \
    && install -d -o agent -g agent /work

ENV LANG=C.UTF-8
USER agent
WORKDIR /work
CMD ["claude"]
