# The image `base` of `moat run`. The maintainer publishes it as ghcr.io/moatvm/base (docs/release.md), and Moat uses the
# one whose digest is in crates/moatvm-session/src/session.rs. A change here does nothing until then. `make image` builds
# it for the tests.
#
# It is an ordinary OCI image without anything of Moat in it, and without an agent: that is installed when a session
# starts (docs/setup.md). moat-init, the session's certificate authority and the workspace come in then as well
# (docs/run.md). An image of your own can be FROM ghcr.io/moatvm/base, or anything else with Git 2.28 or newer, a shell and
# the program in PATH (docs/agents.md).

# node:24-trixie-slim
FROM docker.io/library/node@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6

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
