#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${GATEWAY_DATA_DIR:-/home/armortext/.armortext}"
TLS_DIR="${DATA_DIR}/tls"
API_KEY_FILE="${DATA_DIR}/api.key"
GATEWAY_API_SCRIPT="/opt/armortext/gateway-api.js"

mkdir -p "${TLS_DIR}"

# --- TLS cert provisioning ---
# Three-tier precedence (highest wins):
#   1. BYO inline PEM via env (preferred for prod with internal CA):
#         GATEWAY_TLS_CERT_PEM   -- full server cert + intermediates concatenated
#         GATEWAY_TLS_KEY_PEM    -- private key
#      Lets admins paste a cert signed by an internal CA without bind-mounting
#      files into the container. The cert's SANs MUST include whatever
#      hostname Splunk dials in `gateway_url` or splunk-side TLS verify fails
#      with "Hostname mismatch".
#   2. BYO cert paths via env (preferred for prod when files are bind-mounted):
#         GATEWAY_TLS_CERT       -- path to cert file inside the container
#         GATEWAY_TLS_KEY        -- path to key file inside the container
#      gateway-api.js reads these paths directly; this entrypoint only checks
#      that they're absent before falling back to self-signed.
#   3. Auto self-signed (default, first start only):
#         CN=armortext-gateway
#         SANs: armortext-gateway, localhost, 127.0.0.1
#      Good for sidecar deployments and docker-compose tests. Splunk needs
#      the cert pasted into the account's `Gateway CA Certificate` field
#      (the e2e suite extracts it automatically via docker exec).
if [ -n "${GATEWAY_TLS_CERT_PEM:-}" ] && [ -n "${GATEWAY_TLS_KEY_PEM:-}" ]; then
    echo "Using BYO TLS certificate from GATEWAY_TLS_CERT_PEM / GATEWAY_TLS_KEY_PEM env."
    printf '%s\n' "${GATEWAY_TLS_CERT_PEM}" > "${TLS_DIR}/server.crt"
    printf '%s\n' "${GATEWAY_TLS_KEY_PEM}" > "${TLS_DIR}/server.key"
    chmod 644 "${TLS_DIR}/server.crt"
    chmod 600 "${TLS_DIR}/server.key"
    # Validate the cert parses; openssl exits non-zero on garbage which would
    # otherwise surface as an opaque node TLS error at first request.
    if ! openssl x509 -in "${TLS_DIR}/server.crt" -noout 2>/dev/null; then
        echo "ERROR: GATEWAY_TLS_CERT_PEM did not parse as a PEM certificate." >&2
        exit 1
    fi
    if ! openssl pkey -in "${TLS_DIR}/server.key" -noout 2>/dev/null; then
        echo "ERROR: GATEWAY_TLS_KEY_PEM did not parse as a PEM private key." >&2
        exit 1
    fi
    SAN_LINE=$(openssl x509 -in "${TLS_DIR}/server.crt" -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' ')
    echo "  Cert SAN: ${SAN_LINE:-<none -- splunk-side TLS verify will fail unless hostname-check is off>}"
elif [ -z "${GATEWAY_TLS_CERT:-}" ] && [ ! -f "${TLS_DIR}/server.crt" ]; then
    echo "Generating self-signed TLS certificate (ECDSA P-256, 365 days)..."
    openssl req -x509 \
        -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes \
        -keyout "${TLS_DIR}/server.key" \
        -out "${TLS_DIR}/server.crt" \
        -days 365 \
        -subj "/CN=armortext-gateway" \
        -addext "subjectAltName=DNS:armortext-gateway,DNS:localhost,IP:127.0.0.1" \
        2>/dev/null
    chmod 600 "${TLS_DIR}/server.key"
    chmod 644 "${TLS_DIR}/server.crt"
    echo "  Certificate written to ${TLS_DIR}/server.crt"
    echo "  Key written to ${TLS_DIR}/server.key"
    echo "  NOTE: Certificate expires in 365 days. Regenerate by removing"
    echo "        ${TLS_DIR}/server.crt and restarting the container."
    echo ""
    echo "  To trust this cert from Splunk, copy the CA cert:"
    echo "    docker exec armortext-gateway cat ${TLS_DIR}/server.crt"
    echo "  Then paste it into the 'Gateway CA Certificate' field in the Splunk UI."
    echo "  (The e2e test suite extracts this automatically -- see tests/e2e/conftest.py)"
    echo ""
fi

# --- Egress (outbound) CA trust ---
# Lets the embedded AT CLI's Node fetch() trust an internal/MITM CA when the
# container's egress traverses a TLS-intercepting corporate proxy or VPN.
# Symptom without this: `runGateway` returns 502, gateway error body is
# `TypeError: fetch failed ... SELF_SIGNED_CERT_IN_CHAIN`, AT CLI never reaches
# upstream auth. NODE_EXTRA_CA_CERTS is honored by Node 12+ at process start
# and is propagated to child_process.execFile by default -- so setting it
# here covers both the gateway-api.js server AND every AT CLI subprocess.
#
# Provide via inline PEM env (multi-line works in .env files when quoted).
# May concatenate multiple PEMs (full chain or multiple CAs). The cert's
# Subject is printed at start for debuggability.
#
# Empty -> skip; AT CLI uses Node's default CA bundle (public CAs only).
if [ -n "${GATEWAY_EGRESS_CA_PEM:-}" ]; then
    EGRESS_CA_FILE="${DATA_DIR}/egress-ca.pem"
    echo "Provisioning egress CA trust from GATEWAY_EGRESS_CA_PEM..."
    printf '%s\n' "${GATEWAY_EGRESS_CA_PEM}" > "${EGRESS_CA_FILE}"
    chmod 644 "${EGRESS_CA_FILE}"
    if ! openssl x509 -in "${EGRESS_CA_FILE}" -noout 2>/dev/null; then
        echo "ERROR: GATEWAY_EGRESS_CA_PEM does not parse as PEM (first cert)." >&2
        echo "       Bytes received (first 200 chars): ${GATEWAY_EGRESS_CA_PEM:0:200}" >&2
        exit 1
    fi
    CA_COUNT=$(grep -c 'BEGIN CERTIFICATE' "${EGRESS_CA_FILE}" || echo 0)
    echo "  ${CA_COUNT} CA cert(s) installed at ${EGRESS_CA_FILE}"
    # Print subject+issuer of every cert in the bundle for ops debugging.
    # openssl crl2pkcs7 turns a PEM bundle into a single PKCS#7 envelope that
    # `openssl pkcs7 -print_certs -noout` then walks; works for any cert count.
    openssl crl2pkcs7 -nocrl -certfile "${EGRESS_CA_FILE}" 2>/dev/null \
        | openssl pkcs7 -print_certs -noout 2>/dev/null \
        | grep -E '^(subject|issuer)' | sed 's/^/  /' || true
    export NODE_EXTRA_CA_CERTS="${EGRESS_CA_FILE}"
    echo "  NODE_EXTRA_CA_CERTS=${EGRESS_CA_FILE}"
fi

# --- API key generation (first start only) ---
KEY_GENERATED=false
if [ -z "${GATEWAY_API_KEY:-}" ] && [ ! -f "${API_KEY_FILE}" ]; then
    echo "Generating random API key..."
    openssl rand -hex 32 > "${API_KEY_FILE}"
    chmod 600 "${API_KEY_FILE}"
    KEY_GENERATED=true
fi

# Print API key only on first generation or when GATEWAY_PRINT_KEY is set.
# On subsequent starts, retrieve with: docker exec armortext-gateway cat /home/armortext/.armortext/api.key
if { [ "${KEY_GENERATED}" = "true" ] || [ "${GATEWAY_PRINT_KEY:-}" = "true" ]; } \
   && [ -z "${GATEWAY_API_KEY:-}" ] && [ -f "${API_KEY_FILE}" ]; then
    echo ""
    echo "============================================"
    echo "  Gateway API Key (paste into Splunk UI):"
    echo "  $(cat "${API_KEY_FILE}")"
    echo "============================================"
    echo ""
    if [ "${KEY_GENERATED}" = "true" ]; then
        echo "  The key will not be printed again on restart."
        echo "  To retrieve it later:"
        echo "    docker exec armortext-gateway cat ${API_KEY_FILE}"
        echo "  To force printing on every start, set GATEWAY_PRINT_KEY=true"
        echo ""
    fi
fi

echo "ArmorText Gateway API starting (version ${ARMORTEXT_VERSION:-unknown})"
echo ""

exec node "${GATEWAY_API_SCRIPT}"
