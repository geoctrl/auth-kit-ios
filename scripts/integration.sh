#!/usr/bin/env bash
# Runs the integration tests against a pinned auth-kit-server image, using the server repo's compose.yaml
# (a checkout of https://github.com/geoctrl/auth-kit-server).
#   scripts/integration.sh            # swift test on macOS
#   scripts/integration.sh simulator  # xcodebuild test on the iOS simulator
# Env: SERVER_DIR (default ../server), AUTH_KIT_IMAGE (default the pinned tag below), SIMULATOR_ID, KEEP_STACK=1.
set -euo pipefail

PINNED_IMAGE="ghcr.io/geoctrl/auth-kit-server:0.1.4"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVER_DIR="${SERVER_DIR:-$ROOT/../server}"
[ -f "$SERVER_DIR/compose.yaml" ] || SERVER_DIR="$ROOT/../../server"  # from a worktree
export AUTH_KIT_IMAGE="${AUTH_KIT_IMAGE:-$PINNED_IMAGE}"
export AUTH_PORT=3130 BACKEND_PORT=3230 PG_PORT=5437
# Placeholder Google client (not real keys): turns the provider on so link-intent returns a URL.
export GOOGLE_CLIENT_IDS="${GOOGLE_CLIENT_IDS:-authkit-ios-test.apps.googleusercontent.com}"
export GOOGLE_CLIENT_SECRET="${GOOGLE_CLIENT_SECRET:-placeholder-not-a-secret}"
# Email-link app pages (the server's compose.yaml passes them through). Emails link to <url>?token=…, which
# the tests hand to AuthClient.handle(url:). http(s) only; the server refuses custom schemes.
export MAGIC_LINK_URL="${MAGIC_LINK_URL:-https://localhost/auth/magic-link}"
export RESET_PASSWORD_URL="${RESET_PASSWORD_URL:-https://localhost/auth/reset-password}"
export VERIFY_EMAIL_URL="${VERIFY_EMAIL_URL:-https://localhost/auth/verify-email}"
PROJECT=authkit-ios

# A locally built image (auth-kit-server:<version>, from the server repo) stands in if the published one is absent.
if ! docker image inspect "$AUTH_KIT_IMAGE" >/dev/null 2>&1 && ! docker pull -q "$AUTH_KIT_IMAGE" >/dev/null 2>&1; then
  LOCAL_IMAGE="auth-kit-server:${AUTH_KIT_IMAGE##*:}"
  docker image inspect "$LOCAL_IMAGE" >/dev/null 2>&1 && AUTH_KIT_IMAGE="$LOCAL_IMAGE"
fi
echo "Server image: $AUTH_KIT_IMAGE"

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
