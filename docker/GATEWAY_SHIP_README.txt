ArmorText gateway — dedicated server bundle
============================================

Contents:
  README.txt              (this file)
  .env.example              Copy to .env and set passwords, ports, ARMORTEXT_VERSION as needed
  docker/docker-compose.gateway.yml
  docker/gateway/           Dockerfile, gateway-api.js, entrypoint.sh (AppImage download at build time)

Requirements on the target host: Docker Engine + Docker Compose v2.

Quick start (from the directory where you extracted this archive, e.g.
`tar -xzf armortext-gateway-ship-*.tar.gz`):

  cp .env.example .env
  # Edit .env — at minimum set a strong value if you export SPLUNK_* vars elsewhere;
  # for gateway-only, see GATEWAY_* and ARMORTEXT_VERSION.

  docker compose -f docker/docker-compose.gateway.yml up -d --build

HTTPS API (default): https://localhost:3443
Change the published host port with environment variable GATEWAY_PUBLISH_PORT (see .env.example).

First container start generates a self-signed TLS cert and API key. Read the
container logs for the API key, or:

  docker exec armortext-gateway cat /home/armortext/.armortext/api.key

Copy /home/armortext/.armortext/tls/server.crt from the container into Splunk’s
“Gateway CA Certificate” field if you use the self-signed cert.

Stop:

  docker compose -f docker/docker-compose.gateway.yml down

For Splunk add-on installation, use the separate Splunk_TA_armortext_gateway-*.tar.gz
package from the same release/build.
