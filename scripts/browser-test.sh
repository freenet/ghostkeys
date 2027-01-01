#!/bin/bash
# Build the vault UI and drive it in a real browser.
#
# Why this exists: the vault ships as a WASM bundle, so a Rust test that renders
# a component tree to a string does not exercise the compiled bundle, its event
# handlers, or its asset paths. Everything about whether a user can actually see
# and click the thing lives on the other side of that boundary.
#
# Runs with `--features example-data,no-sync`: no node connection, deterministic
# identities, and both the backed-up and un-backed-up states present.
#
# Built `--release`, because that is the bundle that gets published. A debug
# build can differ in ways that matter here -- asset hashing, what ends up in
# the output directory, and anything template-related -- so checking debug
# would be checking something users never receive.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PORT="${VAULT_TEST_PORT:-8977}"
echo "==> Building UI (release, example-data, no-sync)"
(cd ui && dx build --release --features example-data,no-sync >/dev/null)

BUNDLE="target/dx/ghostkey-ui/release/web/public"
[ -f "$BUNDLE/index.html" ] || { echo "ERROR: no bundle at $BUNDLE" >&2; exit 1; }

# The gateway serves a webapp under /v1/contract/web/<id>/, and dx bakes that
# prefix into the bundle's asset URLs. Serving at `/` gives 404s for every asset
# and a blank page, so the harness reproduces the gateway's shape.
CONTRACT_PATH="$(grep -oE '/v1/contract/web/[A-Za-z0-9]+' "$BUNDLE/index.html" | head -1)"
if [ -z "$CONTRACT_PATH" ]; then
    echo "ERROR: could not find the contract path baked into index.html" >&2
    echo "The bundle layout changed; update this script and the spec." >&2
    exit 1
fi

SERVE_ROOT="$(mktemp -d)"
mkdir -p "$SERVE_ROOT$CONTRACT_PATH"
cp -r "$BUNDLE"/* "$SERVE_ROOT$CONTRACT_PATH/"
# And at the vault's post-quantum address, which needs a build of its own.
NEW_PATH="/v1/contract/web/$(cat published-contract/contract-id-pq.txt)"
echo "==> Building UI for the post-quantum address"
(cd ui && dx build --release --features example-data,no-sync --base-path "${NEW_PATH#/}" >/dev/null)
# The page would also work with assets from the old path, which is served here.
bash scripts/check-bundle-address.sh "${NEW_PATH##*/}"
mkdir -p "$SERVE_ROOT$NEW_PATH"
cp -r "$BUNDLE"/* "$SERVE_ROOT$NEW_PATH/"

SERVER_PID=""
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    rm -rf "$SERVE_ROOT"
}
trap cleanup EXIT

# Served under the gateway's real sandbox CSP, not a bare static server --
# see ui/tests/browser/serve.py. Without it a CDN asset passes every check
# here and is blocked for every actual user.
echo "==> Serving $CONTRACT_PATH on :$PORT (with gateway CSP)"
python3 ui/tests/browser/serve.py "$PORT" "$SERVE_ROOT" >/dev/null 2>&1 &
SERVER_PID=$!

URL="http://127.0.0.1:$PORT$CONTRACT_PATH/"
for _ in $(seq 1 30); do
    if curl -sf -o /dev/null "$URL"; then break; fi
    sleep 0.5
done
curl -sf -o /dev/null "$URL" || { echo "ERROR: server never came up at $URL" >&2; exit 1; }

echo "==> Running browser checks"
cd ui/tests/browser
[ -d node_modules ] || npm install --silent
NEW_VAULT_URL="http://127.0.0.1:$PORT$NEW_PATH/" VAULT_URL="$URL" node vault.spec.mjs
