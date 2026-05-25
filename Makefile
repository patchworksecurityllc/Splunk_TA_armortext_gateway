# Splunk Add-on UCC Generator — canonical CLI and flags:
#   https://github.com/splunk/addonfactory-ucc-generator/blob/develop/docs/commands.md
#   https://github.com/splunk/addonfactory-ucc-generator/blob/develop/docs/quickstart.md
# (UCC quickstart: spl/upstream-docs/splunk-docs/addonfactory-ucc-generator/docs/)
#
# Quickstart-equivalent invocations from repo root:
#   ucc-gen build --source package --config globalConfig.json -o output --overwrite
#   ucc-gen package --path output/Splunk_TA_armortext_gateway -o dist
#
# TA_VERSION defaults to info.id.version from package/app.manifest (ucc-gen --ta-version).
# Bump the manifest for releases; override on the command line for one-off iteration, e.g.
#   make package TA_VERSION=0.2.0-rc1

.PHONY: build test lint dev dev-down gateway-up gateway-down clean package gateway-bundle deliverables help venv _venv-check deploy deploy-fast deploy-gateway test-e2e test-e2e-up test-e2e-down test-e2e-reset test-e2e-redeploy test-e2e-doctor test-e2e-logs test-gateway _e2e-install-app _fix-host-perms _e2e-extract-egress-ca

ADDON_NAME := Splunk_TA_armortext_gateway
SOURCE_DIR := package
CONFIG     := globalConfig.json
OUTPUT_DIR := output
TA_VERSION ?= $(shell python3 -c "import json,sys; print(json.load(open('package/app.manifest'))['info']['id']['version'])" 2>/dev/null || echo unknown)
GATEWAY_SHIP_TAR := dist/armortext-gateway-ship-$(TA_VERSION).tar.gz

# Recipes run `. "$(VENV)/bin/activate" && …` so ucc-gen / pip / pytest use the venv (PEP 668-safe).
PYTHON ?= python3
VENV ?= .venv
RUN := . "$(VENV)/bin/activate" &&

help: ## Show this help
	@grep -E '^[-a-zA-Z0-9_]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "%-15s %s\n", $$1, $$2}'

_venv-check:
	@test -f "$(VENV)/bin/activate" || { echo >&2 "Missing $(VENV). Run: make venv"; exit 1; }
	@$(RUN) command -v ucc-gen >/dev/null || { echo >&2 "ucc-gen not in $(VENV). Run: make venv"; exit 1; }

venv: ## Create $(VENV) and install UCC + dev tools (ruff, pytest, requests, python-dotenv, ...)
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install -U pip
	$(VENV)/bin/pip install 'splunk-add-on-ucc-framework>=6.0,<7' ruff pytest pytest-cov responses pre-commit pip-audit requests python-dotenv

build: _venv-check ## Build the Splunk add-on with UCC (TA_VERSION reads package/app.manifest info.id.version)
	# Strip pytest-generated __pycache__ / *.pyc from package/bin BEFORE ucc-gen
	# copies the tree into output/. Splunk AppInspect's `check_for_compiled_python`
	# is a hard FAILURE for Splunkbase Cloud, and pytest writes these into the
	# source tree whenever tests import modules from package/bin/.
	find $(SOURCE_DIR) -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
	find $(SOURCE_DIR) -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true
	$(RUN) ucc-gen build --source $(SOURCE_DIR) --config $(CONFIG) -o $(OUTPUT_DIR) --overwrite \
		--ta-version $(TA_VERSION)
	# UCC framework bug workaround: alert-form checkbox <input> tags are
	# generated without value="1", which causes Splunk Web's saved-search
	# "Save As → Alert" modal to silently drop the checkbox param on save
	# (Save button does nothing, no error). Splunk's own modular alerts
	# (e.g. splunk_instrumentation/outputtelemetry.html) always emit
	# value="1". This step is idempotent.
	$(RUN) python scripts/patch_alert_form_html.py --quiet \
		$(OUTPUT_DIR)/$(ADDON_NAME)/default/data/ui/alerts
	# Belt-and-braces: ucc-gen copies package/ verbatim, so even if pytest runs
	# between `find` above and `ucc-gen build`, sweep the output tree too. This
	# also catches the case where ucc-gen's vendored lib/ install (`pip install
	# --target lib/`) leaves __pycache__ behind from its own build artifacts.
	find $(OUTPUT_DIR)/$(ADDON_NAME) -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
	find $(OUTPUT_DIR)/$(ADDON_NAME) -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true

package: build ## Build and package Splunk TA to dist/*.tar.gz (UCC ucc-gen package -o dist)
	mkdir -p dist
	$(RUN) ucc-gen package --path $(OUTPUT_DIR)/$(ADDON_NAME) -o dist

gateway-bundle: _venv-check ## Tar.gz gateway-only ship kit: .env.example, compose, docker/gateway, README
	rm -rf dist/.gateway-ship-staging
	mkdir -p dist/.gateway-ship-staging/docker
	cp -a .env.example dist/.gateway-ship-staging/
	cp -a docker/docker-compose.gateway.yml dist/.gateway-ship-staging/docker/
	cp -a docker/gateway/. dist/.gateway-ship-staging/docker/gateway/
	cp -a docker/GATEWAY_SHIP_README.txt dist/.gateway-ship-staging/README.txt
	$(RUN) python -c "import shutil; shutil.make_archive('dist/armortext-gateway-ship-$(TA_VERSION)', 'gztar', root_dir='dist/.gateway-ship-staging')"
	rm -rf dist/.gateway-ship-staging

deliverables: package gateway-bundle ## Splunk TA tar.gz + gateway ship tar.gz in dist/
	@echo "Splunk app: dist/$(ADDON_NAME)-$(TA_VERSION).tar.gz"
	@echo "Gateway kit: $(GATEWAY_SHIP_TAR)"
	@ls -la dist/$(ADDON_NAME)-$(TA_VERSION).tar.gz $(GATEWAY_SHIP_TAR)

validate: build ## Build and validate with AppInspect
	$(RUN) ucc-gen validate --addon-path $(OUTPUT_DIR)/$(ADDON_NAME)

lint: _venv-check ## Run linters
	$(RUN) ruff check .
	$(RUN) ruff format --check .

format: _venv-check ## Auto-format code
	$(RUN) ruff format .
	$(RUN) ruff check --fix .

test: _venv-check ## Run unit tests (excludes integration + e2e)
	$(RUN) pytest tests/ -m "not integration and not e2e" -v

test-all: _venv-check ## Run all tests including integration
	$(RUN) pytest tests/ -v

test-cov: _venv-check ## Run unit tests with coverage
	$(RUN) pytest tests/ -m "not integration" --cov=package/bin --cov-report=term-missing --cov-fail-under=80

dev: ## Start Docker Compose dev environment
	docker compose -f docker/docker-compose.yml up -d

dev-down: ## Stop Docker Compose dev environment
	docker compose -f docker/docker-compose.yml down

dev-logs: ## Tail dev environment logs
	docker compose -f docker/docker-compose.yml logs -f

gateway-up: ## Run ArmorText gateway only (docker/docker-compose.gateway.yml)
	docker compose -f docker/docker-compose.gateway.yml up -d --build

gateway-down: ## Stop gateway-only stack
	docker compose -f docker/docker-compose.gateway.yml down

# Remote deploy: rebuild package and ship to a Splunk search head, preserving
# the user-modified state under local/ + metadata/local.meta so the operator
# does not have to re-enter the gateway account/cert on every iteration.
#
#   make deploy HOST=<search-head.example.com>
#   make deploy HOST=<search-head.example.com> USER=admin    # override SSH user
#   make deploy-fast HOST=<search-head.example.com>          # JS/static only -> splunkweb restart (~30s)
#
# Full deploy issues a `splunk restart splunkd` (~1-2 min) which is required
# when Python, restmap.conf, web.conf, authorize.conf, or inputs.conf changed.
# `deploy-fast` uses `splunk restart splunkweb` (~30s) and is safe ONLY when
# the change is limited to package/appserver/ (custom JS, CSS, static assets).
DEPLOY_USER ?= $(or $(USER),dwl)

deploy: package ## Ship tarball to HOST=<fqdn> and `splunk restart splunkd` (preserves local/)
	@test -n "$(HOST)" || { echo "usage: make deploy HOST=<fqdn>"; exit 1; }
	scp dist/$(ADDON_NAME)-$(TA_VERSION).tar.gz $(DEPLOY_USER)@$(HOST):/tmp/
	scp scripts/deploy-remote.sh $(DEPLOY_USER)@$(HOST):/tmp/
	ssh -t $(DEPLOY_USER)@$(HOST) 'sudo /bin/bash /tmp/deploy-remote.sh /tmp/$(ADDON_NAME)-$(TA_VERSION).tar.gz; \
		rm -f /tmp/$(ADDON_NAME)-$(TA_VERSION).tar.gz /tmp/deploy-remote.sh'

deploy-fast: package ## Ship tarball to HOST=<fqdn> and `splunk restart splunkweb` (preserves local/; JS-only)
	@test -n "$(HOST)" || { echo "usage: make deploy-fast HOST=<fqdn>"; exit 1; }
	scp dist/$(ADDON_NAME)-$(TA_VERSION).tar.gz $(DEPLOY_USER)@$(HOST):/tmp/
	scp scripts/deploy-remote.sh $(DEPLOY_USER)@$(HOST):/tmp/
	ssh -t $(DEPLOY_USER)@$(HOST) 'sudo /bin/bash /tmp/deploy-remote.sh /tmp/$(ADDON_NAME)-$(TA_VERSION).tar.gz --splunkweb; \
		rm -f /tmp/$(ADDON_NAME)-$(TA_VERSION).tar.gz /tmp/deploy-remote.sh'

# Remote gateway deploy: rebuild the ship bundle, ship to HOST, and
# `docker compose up -d --build` the gateway container in the install dir
# (default ~/AT_Gateway). Preserves the operator's .env and the named
# `gateway-data` docker volume (api.key + self-signed TLS cert from first
# start). Does NOT need sudo: docker compose runs as the SSH user, assuming
# that user is in the `docker` group on the remote host.
#
#   make deploy-gateway HOST=<fqdn>
#   make deploy-gateway HOST=<fqdn> USER=admin                       # override SSH user
#   make deploy-gateway HOST=<fqdn> GATEWAY_DIR=/opt/AT_Gateway      # override install dir
GATEWAY_DIR ?= ~/AT_Gateway

deploy-gateway: gateway-bundle ## Ship gateway-bundle to HOST=<fqdn> and docker compose up -d --build (preserves .env + gateway-data volume)
	@test -n "$(HOST)" || { echo "usage: make deploy-gateway HOST=<fqdn> [GATEWAY_DIR=~/AT_Gateway]"; exit 1; }
	scp $(GATEWAY_SHIP_TAR) $(DEPLOY_USER)@$(HOST):/tmp/
	scp scripts/deploy-gateway-remote.sh $(DEPLOY_USER)@$(HOST):/tmp/
	ssh -t $(DEPLOY_USER)@$(HOST) 'bash /tmp/$(notdir scripts/deploy-gateway-remote.sh) /tmp/$(notdir $(GATEWAY_SHIP_TAR)) $(GATEWAY_DIR); \
		rm -f /tmp/$(notdir $(GATEWAY_SHIP_TAR)) /tmp/$(notdir scripts/deploy-gateway-remote.sh)'

clean: ## Remove build artifacts
	rm -rf $(OUTPUT_DIR) dist *.spl *.tar.gz
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true

# -----------------------------------------------------------------------------
# E2E test suite — local-only admin tests against splunk 9.4.10 + gateway in
# Docker. See docs/superpowers/specs/2026-05-14-e2e-test-suite-design.md.
#
# Typical session:
#   make build                    # ensures output/Splunk_TA_armortext_gateway exists
#   make test-e2e-doctor          # confirms .env.test, docker, free ports
#   make test-e2e-up              # cold start ~8min; subsequent ups ~30s
#   make test-e2e                 # the actual test run, ~30s
#   make test-e2e KEEP=1          # don't wipe KV at session end (manual poking)
#   make test-e2e-down            # stop containers; volumes survive
#   make test-e2e-reset           # nuke volumes; next `up` is cold again
# -----------------------------------------------------------------------------

E2E_COMPOSE := docker compose --env-file .env.test -f docker/docker-compose.e2e.yml
HOST_UID := $(shell id -u)
HOST_GID := $(shell id -g)

# One-shot recovery target. NOT a normal dependency anymore -- since the
# compose file no longer bind-mounts output/ or tests/e2e/fixtures/* into
# splunk's etc tree, splunk's ansible can't chown those paths on the host.
# Kept around for users with a tests/e2e/fixtures/{local,metadata}/ tree
# left in 41812-ownership from a pre-cutover branch. Run once after
# upgrading and the files are yours again.
_fix-host-perms:
	@docker run --rm \
		-v "$(PWD)/tests/e2e/fixtures:/fixtures" \
		-v "$(PWD)/output:/output" \
		alpine:3 sh -c 'chown -R $(HOST_UID):$(HOST_GID) /fixtures /output 2>/dev/null || true'

# Install (or reinstall) the built app into the running splunk container
# via `docker cp` instead of a bind-mount. Splunk needs a restart afterward
# to load the app's bin/ python modules and pick up REST handler changes.
# Idempotent. Used by test-e2e-up (initial install) and test-e2e-redeploy
# (warm-cycle iteration after code changes).
_e2e-install-app:
	@echo "Installing built app into splunk container..."
	@docker exec -u root armortext-e2e-splunk rm -rf /opt/splunk/etc/apps/$(ADDON_NAME)
	@docker cp $(OUTPUT_DIR)/$(ADDON_NAME) armortext-e2e-splunk:/opt/splunk/etc/apps/$(ADDON_NAME)
	@docker exec -u root armortext-e2e-splunk chown -R splunk:splunk /opt/splunk/etc/apps/$(ADDON_NAME)
	@echo "Restarting splunkd to load app..."
	@docker exec -u splunk armortext-e2e-splunk /opt/splunk/bin/splunk restart >/dev/null
	@echo "Waiting for splunkd to re-accept auth + serve apps..."
	@# Three readiness signals because each catches a different post-restart
	@# race we hit empirically:
	@#   1. POST /services/auth/login returns a sessionKey -- proves the auth
	@#      subsystem is fully up (server/info is available earlier than this).
	@#   2. GET /services/apps/local/Splunk_TA_armortext_gateway returns 200
	@#      -- proves splunkd discovered the docker-cp'd app and registered it.
	@#      Without this gate, the first pytest run errored 24/24 because
	@#      admin_session fixture tried to call REST endpoints under the app
	@#      that splunkd hadn't loaded yet.
	@#   3. Three consecutive successes -- splunkd flutters briefly during the
	@#      restart's "managers initializing" phase.
	@SP=$$(grep -E '^SPLUNK_PASSWORD=' .env.test | cut -d= -f2- | tr -d '"'); \
	timeout=120; ok_streak=0; \
	while [ $$timeout -gt 0 ]; do \
		key=$$(curl -sk -d "username=admin&password=$$SP&output_mode=json" \
			--max-time 3 https://localhost:$${E2E_SPLUNKD_PORT:-8089}/services/auth/login 2>/dev/null \
			| python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('sessionKey',''))" 2>/dev/null); \
		if [ -n "$$key" ]; then \
			app_code=$$(curl -sk -H "Authorization: Splunk $$key" -o /dev/null -w '%{http_code}' \
				--max-time 3 https://localhost:$${E2E_SPLUNKD_PORT:-8089}/services/apps/local/$(ADDON_NAME) 2>/dev/null || echo 000); \
			if [ "$$app_code" = "200" ]; then ok_streak=$$((ok_streak+1)); \
			else ok_streak=0; fi; \
		else ok_streak=0; fi; \
		if [ $$ok_streak -ge 3 ]; then echo "splunkd stable + app loaded"; break; fi; \
		sleep 2; timeout=$$((timeout-2)); \
	done; \
	if [ $$timeout -le 0 ]; then echo "TIMEOUT waiting for splunkd+app"; exit 1; fi
	@# Warm splunkd's credential vault. /storage/passwords?count=0 enumerates
	@# every encrypted secret; its first hit after a cold splunk start can
	@# take 30-60s while the vault unlocks, but subsequent hits are
	@# millisecond-fast. Without this priming hit, the first pytest run that
	@# does fixture seeding gets a ReadTimeout on this endpoint regardless of
	@# how generous SEED_TIMEOUT is, because it lands in the cold-cache window.
	@# Best-effort: don't abort the recipe if the warm-up times out; the
	@# fixture's SEED_TIMEOUT=15 will catch a still-cold vault and surface a
	@# real test failure with a useful traceback.
	@SP=$$(grep -E '^SPLUNK_PASSWORD=' .env.test | cut -d= -f2- | tr -d '"'); \
	if curl -sk -u "admin:$$SP" --max-time 90 \
		"https://localhost:$${E2E_SPLUNKD_PORT:-8089}/servicesNS/nobody/$(ADDON_NAME)/storage/passwords?output_mode=json&count=0" \
		-o /dev/null; then echo "credential vault warmed"; \
	else echo "WARN: credential vault warm-up timed out (>90s); first test run may be slow"; fi

test-e2e-doctor: ## Pre-flight: docker, .env.test, build artifacts, free ports
	$(RUN) python -m tests.e2e.doctor

# Opt-in egress CA auto-extraction. Triggered ONLY when
# E2E_AUTO_TRUST_EGRESS_CA=1 is set in .env.test. Probes the AT base URL
# from a one-shot openssl container on the same docker network the gateway
# will use, so the chain we see is exactly what the gateway will see. Drops
# the leaf (only roots + intermediates are CAs; trusting the leaf is what
# `-k` does and we want chain-of-trust verification, not bypass).
# Writes to .e2e-egress-ca.pem, which is then exposed to compose via env
# substitution into GATEWAY_EGRESS_CA_PEM. Off by default for safety:
# blindly trusting MITM certs is a credentials-leak liability; only flip
# the switch in dev/test on environments you control.
_e2e-extract-egress-ca:
	@set -e; \
	if [ "$$(grep -E '^E2E_AUTO_TRUST_EGRESS_CA=' .env.test 2>/dev/null | cut -d= -f2- | tr -d '\"')" != "1" ]; then \
		exit 0; \
	fi; \
	host=$$(grep -E '^AT_BASE_URL=' .env.test | cut -d= -f2- | tr -d '\"' | sed -E 's|https?://||; s|/.*||'); \
	host=$${host:-app.armortext.co}; \
	echo "E2E_AUTO_TRUST_EGRESS_CA=1: probing $$host:443 from host openssl..."; \
	if ! command -v openssl >/dev/null 2>&1; then \
		echo "  openssl not found on host; cannot auto-extract. Set GATEWAY_EGRESS_CA_PEM manually."; \
		exit 0; \
	fi; \
	echo | openssl s_client -connect $$host:443 -showcerts -servername $$host 2>/dev/null \
		| awk '/BEGIN CERTIFICATE/{n++} n>=2 && /BEGIN CERTIFICATE/,/END CERTIFICATE/' \
		> .e2e-egress-ca.pem.tmp; \
	if [ ! -s .e2e-egress-ca.pem.tmp ]; then \
		echo "  no MITM CAs in chain (rooted at a public CA already trusted by Node). Skipping."; \
		rm -f .e2e-egress-ca.pem.tmp .e2e-egress-ca.pem; exit 0; \
	fi; \
	mv .e2e-egress-ca.pem.tmp .e2e-egress-ca.pem; \
	subjects=$$(openssl crl2pkcs7 -nocrl -certfile .e2e-egress-ca.pem 2>/dev/null | openssl pkcs7 -print_certs -noout 2>/dev/null | grep '^subject' | head -3 | tr '\n' ';'); \
	echo "  wrote .e2e-egress-ca.pem ($$(grep -c BEGIN .e2e-egress-ca.pem) cert(s))"; \
	echo "  subjects: $$subjects"

test-e2e-up: build test-e2e-doctor _e2e-extract-egress-ca ## Bring stack up; cold ~5min + ~30s install/restart, warm ~30s
	@# When .e2e-egress-ca.pem exists (from `_e2e-extract-egress-ca`),
	@# inject its contents as GATEWAY_EGRESS_CA_PEM so compose passes it to
	@# the gateway env. Multi-line PEM survives `export` -> child compose
	@# because docker compose reads its own process env, not just --env-file.
	@if [ -s .e2e-egress-ca.pem ]; then \
		export GATEWAY_EGRESS_CA_PEM="$$(cat .e2e-egress-ca.pem)"; \
		$(E2E_COMPOSE) up -d --build; \
	else \
		$(E2E_COMPOSE) up -d --build; \
	fi
	@echo "Waiting for splunk healthcheck (up to ~5min cold start)..."
	@timeout=600; \
	while [ $$timeout -gt 0 ]; do \
		state=$$(docker inspect -f '{{.State.Health.Status}}' armortext-e2e-splunk 2>/dev/null || echo missing); \
		if [ "$$state" = "healthy" ]; then echo "splunk healthy"; break; fi; \
		if [ "$$state" = "unhealthy" ]; then echo "FAIL: splunk unhealthy"; exit 1; fi; \
		sleep 5; timeout=$$((timeout-5)); \
	done; \
	if [ $$timeout -le 0 ]; then echo "TIMEOUT waiting for splunk healthy"; exit 1; fi
	$(MAKE) _e2e-install-app
	@echo "Stack up. Run \`make test-e2e\` to test."

test-e2e-redeploy: build _e2e-install-app ## Rebuild app + reinstall into running stack (warm iteration, ~45s)
	@echo "App redeployed. Run \`make test-e2e\` to retest."

test-e2e: ## Run e2e tests against running stack; pass KEEP=1 to skip end-of-session wipe
	@# timeout_func_only=true is set in pyproject.toml so the per-test 6s
	@# budget applies to test bodies only, not the session-scoped admin_session
	@# fixture (which seeds users, roles, accounts, and KV ACLs via 15+ REST
	@# calls; can take 10-20s on a freshly restarted splunkd). The fixture's
	@# individual HTTP calls are bounded by conftest.SEED_TIMEOUT (15s).
	$(RUN) pytest tests/e2e/ -m e2e -v --timeout=6 $(if $(filter 1,$(KEEP)),--keep-state)

test-e2e-down: ## Stop containers (volumes survive; next `up` is warm)
	$(E2E_COMPOSE) down

test-e2e-reset: ## Nuke containers + volumes (next `up` is cold ~8min)
	$(E2E_COMPOSE) down -v

test-e2e-logs: ## Tail e2e stack logs (splunk + gateway)
	$(E2E_COMPOSE) logs -f

test-gateway: build ## Run gateway-only integration tests against the e2e gateway container
	$(RUN) pytest tests/test_api_integration.py -m integration -v
