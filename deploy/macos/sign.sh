#!/usr/bin/env bash
# Signs a program so that it may start VMs, unless it is signed like that already: it may be running.
#
#   deploy/macos/sign.sh PROGRAM
#
# The signature is ad hoc: it says that the program may start VMs, not who has made it.
set -euo pipefail

# Another one may be signing it at the same time.
for _ in 1 2 3 4 5; do
  if codesign --display --entitlements - "$1" 2>/dev/null | grep -q com.apple.security.virtualization; then exit 0; fi
  codesign --force --sign - --entitlements "$(dirname "$0")/moat.entitlements" "$1" 2>/dev/null || sleep 0.3
done
echo "sign: cannot sign $1" >&2
exit 1
