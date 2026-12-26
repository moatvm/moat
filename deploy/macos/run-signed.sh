#!/usr/bin/env bash
# Signs a program so that it may start VMs, and runs it. Cargo starts the tests with VMs through this on macOS
# (CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER in the Makefile).
#
#   deploy/macos/run-signed.sh PROGRAM [ARGUMENT...]
set -euo pipefail

"$(dirname "$0")/sign.sh" "$1"
exec "$@"
