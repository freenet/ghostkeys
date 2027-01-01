#!/bin/bash
# Check that the built UI is for the contract id given, and for no other. The id
# is baked into the bundle, so a bundle published at another address loads its
# code from the address it was built for.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

HTML="target/dx/ghostkey-ui/release/web/public/index.html"
FOUND="$(grep -oE '/contract/web/[A-Za-z0-9]+' "$HTML" | sort -u || true)"
if [ "$FOUND" != "/contract/web/$1" ]; then
    echo "ERROR: $HTML is not built for $1. It names: ${FOUND:-nothing}" >&2
    exit 1
fi
