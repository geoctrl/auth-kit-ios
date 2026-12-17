#!/usr/bin/env bash
# Runs the integration tests against a pinned auth-kit-server image, using the server repo's compose.yaml.
#   scripts/integration.sh            # swift test on macOS
#   scripts/integration.sh simulator  # xcodebuild test on the iOS simulator
# Env: SERVER_DIR (default ../server), AUTH_KIT_IMAGE (default the pinned tag below), SIMULATOR_ID, KEEP_STACK=1.
set -euo pipefail

PINNED_IMAGE="auth-kit-server:0.1.2"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVER_DIR="${SERVER_DIR:-$ROOT/../server}"
[ -f "$SERVER_DIR/compose.yaml" ] || SERVER_DIR="$ROOT/../../server"  # from a worktree
export AUTH_KIT_IMAGE="${AUTH_KIT_IMAGE:-$PINNED_IMAGE}"
export AUTH_PORT=3130 BACKEND_PORT=3230 PG_PORT=5437
# Placeholder Google client (not real keys): turns the provider on so link-intent returns a URL.
export GOOGLE_CLIENT_IDS="${GOOGLE_CLIENT_IDS:-authkit-ios-test.apps.googleusercontent.com}"
export GOOGLE_CLIENT_SECRET="${GOOGLE_CLIENT_SECRET:-placeholder-not-a-secret}"
PROJECT=authkit-ios

compose() { docker compose -f "$SERVER_DIR/compose.yaml" -p "$PROJECT" "$@"; }
compose up -d --wait --no-build
[ "${KEEP_STACK:-0}" = 1 ] || trap 'compose down -v' EXIT

export AUTHKIT_INTEGRATION_URL="http://localhost:$AUTH_PORT"
export AUTHKIT_FAKE_BACKEND_URL="http://localhost:$BACKEND_PORT"
cd "$ROOT"
if [ "${1:-}" = simulator ]; then
  if [ -n "${SIMULATOR_ID:-}" ]; then DEST="platform=iOS Simulator,id=$SIMULATOR_ID"
  else DEST="platform=iOS Simulator,name=iPhone 17 Pro,OS=latest"; fi
  TEST_RUNNER_AUTHKIT_INTEGRATION_URL="$AUTHKIT_INTEGRATION_URL" \
  TEST_RUNNER_AUTHKIT_FAKE_BACKEND_URL="$AUTHKIT_FAKE_BACKEND_URL" \
    xcodebuild test -scheme AuthKit-Package -destination "$DEST" -only-testing:AuthKitIntegrationTests
else
  swift test --filter AuthKitIntegrationTests
fi
