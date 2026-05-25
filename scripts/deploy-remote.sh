#!/usr/bin/env bash
#
# Atomically install a Splunk_TA_armortext_gateway tarball into
# /opt/splunk/etc/apps/ on the local host, PRESERVING the user-modified
# state in `local/` and `metadata/local.meta`. Restarts splunkd at the end.
#
# Intended to run as root via sudo on the search head:
#
#   sudo /bin/bash deploy-remote.sh \
#       /tmp/Splunk_TA_armortext_gateway-0.2.0.tar.gz \
#       [--splunkweb]   # faster restart for static-asset-only changes
#
# Without `--splunkweb` the script does a full splunkd restart (~1-2 min)
# which is required when Python, restmap.conf, web.conf, authorize.conf,
# or inputs.conf changed.
#
# Why rsync --delete with excludes instead of `rm -rf` + tar:
#   * Tar-extract on its own doesn't remove handler files deleted in newer
#     versions (stale .py from the old build keeps running).
#   * `rm -rf $APP` + tar wipes local/ on every iteration, forcing the user
#     to re-enter the gateway account + cert on the Accounts tab.
#   * `rsync -a --delete --exclude=local/ --exclude=metadata/local.meta`
#     gets both right: stale source files removed, user state preserved.

set -euo pipefail

TARBALL="${1:?usage: deploy-remote.sh <tarball> [--splunkweb]}"
RESTART_TARGET="splunkd"
if [[ "${2:-}" == "--splunkweb" ]]; then
    RESTART_TARGET="splunkweb"
fi

SPLUNK_HOME="${SPLUNK_HOME:-/opt/splunk}"
ADDON_NAME="Splunk_TA_armortext_gateway"
APP_DIR="$SPLUNK_HOME/etc/apps/$ADDON_NAME"

if [[ ! -f "$TARBALL" ]]; then
    echo "FAIL: tarball not found: $TARBALL" >&2
    exit 1
fi

STAGE="$(mktemp -d -t spl-ta-deploy-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

echo "==> Extracting $TARBALL to $STAGE"
tar -xzf "$TARBALL" -C "$STAGE"

if [[ ! -d "$STAGE/$ADDON_NAME" ]]; then
    echo "FAIL: tarball does not contain $ADDON_NAME/ at the top level" >&2
    exit 1
fi

echo "==> Syncing into $APP_DIR (preserving local/ + metadata/local.meta)"
mkdir -p "$APP_DIR"
rsync -a --delete \
    --exclude="local/" \
    --exclude="metadata/local.meta" \
    "$STAGE/$ADDON_NAME/" \
    "$APP_DIR/"

echo "==> Restoring ownership to splunk:splunk"
chown -R splunk:splunk "$APP_DIR"

echo "==> Restarting $RESTART_TARGET"
"$SPLUNK_HOME/bin/splunk" restart "$RESTART_TARGET"

echo "==> Done"
