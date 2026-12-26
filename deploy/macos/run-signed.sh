#!/usr/bin/env bash
# Signs a program so that it may start VMs, and runs it. Cargo starts the tests with VMs through this on macOS
# (CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER in the Makefile). The signature is ad hoc: it is good on this machine only.
#
#   deploy/macos/run-signed.sh PROGRAM [ARGUMENT...]
set -euo pipefail

signed() { codesign --display --entitlements - "$1" 2>/dev/null | grep -q com.apple.security.virtualization; }

# Not again if it is done, because the program may be running.
signed "$1" ||
  codesign --force --sign - --entitlements "$(dirname "$0")/moat.entitlements" "$1" 2>/dev/null ||
  { echo "run-signed: cannot sign $1" >&2; exit 1; }
exec "$@"
