#!/usr/bin/env bash
# Sets up the GitHub Actions runner for moatvm/moat on a Linux host (docs/ci.md), as a user of its own: no sudo, no
# container engine, nothing outside its home. Run it as a user with sudo, with a registration token on stdin. Running
# it again updates rustup and keeps the runner and its registration. From your machine:
#
#   scp deploy/ci-runner/setup.sh HOST:/tmp/moat-ci-runner-setup.sh
#   gh api -X POST repos/moatvm/moat/actions/runners/registration-token -q .token |
#     ssh HOST bash /tmp/moat-ci-runner-setup.sh
#
# Only while the repository is private: a pull request from a fork could run its code here (docs/ci.md).
#
# Needs on the host: x86_64, systemd, git, make, gcc, curl, tar and sha256sum.
set -euo pipefail
U=moat-ci
REPO=https://github.com/moatvm/moat
read -r TOKEN
# Without a login GitHub shows only a public repository; a private one is a 404. Anything else is no answer.
status=$(curl -sSL -o /dev/null -w '%{http_code}' "$REPO")
if [ "$status" != 404 ]; then
  echo "setup.sh: $REPO has to be private, but answers without a login: HTTP $status" >&2
  exit 1
fi
if ! getent passwd "$U" >/dev/null; then
  sudo useradd --create-home --shell /bin/bash --comment "GitHub Actions runner for moat" "$U"
  sudo passwd -l "$U" >/dev/null
fi
sudo chmod 700 "$(getent passwd "$U" | cut -d: -f6)"
uid=$(id -u "$U")
# The whole user: at most 4 CPUs and 8 GB, and less weight than the other services on the host.
sudo systemctl set-property "user-$uid.slice" CPUQuota=400% MemoryMax=8G MemorySwapMax=0 CPUWeight=20 IOWeight=20 \
  TasksMax=4096
sudo loginctl enable-linger "$U"
sudo systemctl start "user@$uid.service"

{ echo "$TOKEN"; echo "$REPO"; cat <<'RUNNER'; } |
set -euo pipefail
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# The runner updates itself after this; the checksum is the one in the release notes of this version.
RUNNER_VERSION=2.339.1
RUNNER_SHA256=54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f
# https://static.rust-lang.org/rustup/archive/<version>/x86_64-unknown-linux-gnu/rustup-init.sha256
RUSTUP_VERSION=1.29.4
RUSTUP_SHA256=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13

cd ~
mkdir -p dl runner .config/systemd/user
cd dl
runner_tar=actions-runner-linux-x64-$RUNNER_VERSION.tar.gz
curl -fsSLO "https://github.com/actions/runner/releases/download/v$RUNNER_VERSION/$runner_tar"
curl -fsSLO "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init"
echo "$RUNNER_SHA256  $runner_tar" | sha256sum -c -
echo "$RUSTUP_SHA256  rustup-init" | sha256sum -c -
# No default toolchain: each job installs the one pinned in rust-toolchain.toml. The host may have a Rust of its own
# in /usr/bin; the runner's PATH puts ~/.cargo/bin first, so rustup-init need not stop for it.
chmod +x rustup-init
RUSTUP_INIT_SKIP_PATH_CHECK=yes ./rustup-init -y --no-modify-path --profile minimal --default-toolchain none
[ -x ~/runner/config.sh ] || tar xzf "$runner_tar" -C ~/runner
cd ~
rm -r dl

cd ~/runner
[ -f .runner ] || ./config.sh --unattended --replace --url "$REPO" --token "$TOKEN" --name moat-ci --labels moat \
  --work _work 2>&1 | grep -vi token | tail -6
cat > ~/.config/systemd/user/actions-runner.service <<UNIT
[Unit]
Description=GitHub Actions runner for moatvm/moat
[Service]
WorkingDirectory=%h/runner
Environment=PATH=%h/.cargo/bin:/usr/local/bin:/usr/bin:/usr/sbin
ExecStart=%h/runner/run.sh
Restart=always
RestartSec=10
KillMode=mixed
TimeoutStopSec=60
[Install]
WantedBy=default.target
UNIT
systemctl --user daemon-reload
systemctl --user enable -q --now actions-runner.service
sleep 6
systemctl --user is-active actions-runner
journalctl --user -u actions-runner -n 4 --no-pager -o cat 2>/dev/null || true
RUNNER
  sudo -u "$U" -H bash -c 'read -r TOKEN; read -r REPO; export TOKEN REPO; exec bash -s'
