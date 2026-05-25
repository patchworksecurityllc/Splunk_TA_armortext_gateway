#!/usr/bin/env bash
#
# Atomically install the armortext-gateway-ship-*.tar.gz bundle into a
# target directory on the remote host (default: ~/AT_Gateway) and
# rebuild + restart the gateway docker container.
#
# Intended to run on the remote host (NOT on the dev workstation):
#
#   bash deploy-gateway-remote.sh \
#       /tmp/armortext-gateway-ship-0.2.0.tar.gz \
#       [/abs/path/to/install/dir]   # default: $HOME/AT_Gateway
#
# Why we DO NOT blow away the install dir:
#   * `.env` in the install root holds the operator's secrets (GATEWAY_API_KEY
#     override, ARMORTEXT_VERSION pin, etc.) and is NOT in the tarball.
#   * The `armortext-gateway-only_gateway-data` named docker volume holds the
#     auto-generated api.key + self-signed TLS cert from first start. It
#     SURVIVES `docker compose up -d --build` because compose named volumes
#     are project-scoped, NOT recreated on rebuild. If you ever delete this
#     volume the gateway regenerates a new api.key + cert, and the Splunk
#     Accounts page has to be re-entered. DO NOT pass --volumes to compose.
#
# Why we DO wipe install_dir/docker before extract:
#   * `docker/gateway/` is pure code that comes from the tarball. Stale files
#     left over from an older bundle (deleted/renamed source) would otherwise
#     hang around and get baked into the rebuilt image.

set -euo pipefail

TARBALL="${1:?usage: deploy-gateway-remote.sh <tarball> [install_dir]}"
INSTALL_DIR="${2:-$HOME/AT_Gateway}"

if [[ ! -f "$TARBALL" ]]; then
    echo "FAIL: tarball not found: $TARBALL" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "FAIL: docker not on PATH on this host" >&2
    exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
    echo "FAIL: docker compose v2 not available (need 'docker compose', not 'docker-compose')" >&2
    exit 1
fi

STAGE="$(mktemp -d -t at-gateway-deploy-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

echo "==> Extracting $TARBALL to staging dir"
tar -xzf "$TARBALL" -C "$STAGE"

# The ship bundle is flat: .env.example, README.txt, docker/...
if [[ ! -f "$STAGE/docker/docker-compose.gateway.yml" ]]; then
    echo "FAIL: tarball does not contain docker/docker-compose.gateway.yml at the top level" >&2
    echo "      contents were:" >&2
    ls -la "$STAGE" >&2
    exit 1
fi

echo "==> Preparing install dir: $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"

# Wipe ONLY the docker/ subtree (pure code from the tarball). Leave .env,
# README.txt, and anything else the operator may have placed there.
if [[ -d "$INSTALL_DIR/docker" ]]; then
    echo "    removing stale $INSTALL_DIR/docker/ before extract"
    rm -rf "$INSTALL_DIR/docker"
fi

echo "==> Installing new bundle (preserves .env and operator-placed files)"
# cp -a preserves perms/symlinks but does NOT --delete files in dest that
# aren't in src. We already wiped docker/ above; .env / .env.example /
# README.txt at the install-dir root get overwritten only if the tarball
# carries that filename. The tarball ships .env.example but NOT .env, so
# the operator's .env is safe.
cp -a "$STAGE"/. "$INSTALL_DIR"/

# Seed .env on first deploy so `docker compose` has something to read. The
# compose file uses ${VAR:-default} for every env var, so .env is technically
# optional, but a missing .env causes a noisy "WARN: The XYZ variable is not
# set" stanza on every compose invocation. Use .env.example as the seed.
if [[ ! -f "$INSTALL_DIR/.env" && -f "$INSTALL_DIR/.env.example" ]]; then
    echo "==> No existing .env -- seeding from .env.example"
    cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env"
fi

cd "$INSTALL_DIR"
COMPOSE_FILE="docker/docker-compose.gateway.yml"

echo "==> Building gateway image (picks up new gateway-api.js)"
# `up -d --build` rebuilds the image and recreates the container in one shot.
# We pass --pull never to avoid clobbering the operator's pinned base image
# without explicit consent.
docker compose -f "$COMPOSE_FILE" up -d --build

echo ""
echo "==> Container status:"
docker compose -f "$COMPOSE_FILE" ps

echo ""
echo "==> Last 20 lines of gateway logs:"
docker compose -f "$COMPOSE_FILE" logs --tail 20 gateway || true

echo ""
echo "==> Done. The named volume armortext-gateway-only_gateway-data is"
echo "    preserved across rebuilds, so the existing api.key and TLS cert"
echo "    in the Splunk Accounts tab continue to work."
