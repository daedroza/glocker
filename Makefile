.PHONY: all ensure-init dev-tarball test-deps build-all init install full-install test release migrate deploy deploy-full deploy-rules db-backup help

.DEFAULT_GOAL:=all
help: ## display this help message
	@echo "Please use \`make <target>' where <target> is one of"
	@perl -nle'print $& if m{^[a-zA-Z_-]+:.*?## .*$$}' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m  %-25s\033[0m %s\n", $$1, $$2}'




# Build version stamped into binaries via -ldflags -X main.version. git describe
# gives the nearest tag + commits-since + short sha, and -dirty flags an
# uncommitted tree, so `glockpeek -version` / the dashboard footer say exactly
# what's running. Falls back to "dev" outside a git checkout.
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOLDFLAGS := -ldflags "-X main.version=$(VERSION)"

# ── Deploy knobs ─────────────────────────────────────────────
# Defaults suit a standalone glocker checkout. Override on the command line or
# from a parent Makefile — the private hosted repo passes these pointing at its
# own out-of-tree config/secrets (e.g. GLOCKPEEK_CONF=$(abspath conf/glockpeek.yaml)).
DEPLOY_USER    ?= root
# The box to ssh to — no default: a public domain may front a load balancer that
# forwards only 80/443, where ssh would just hang. Pass the node's address.
DEPLOY_HOST    ?=
# Fail fast on an unreachable host instead of hanging.
SSH_OPTS       ?= -o ConnectTimeout=10
# (Comments sit on their own lines: a trailing `# …` would leave spaces in the value.)
# Server config with secrets (gitignored).
GLOCKPEEK_CONF ?= conf/glockpeek.yaml
# Curated starter rules (hosted-only, gitignored).
TAGS_FILE      ?= tags.json
# Local pg_dump destination (gitignored).
DB_BACKUP_DIR  ?= deploy/backups
# Set → dump this DB (e.g. managed PG); empty → on-box postgres.
DB_DSN         ?=

# When invoked via `sudo make`, run repo-writing steps (init, build)
# as the calling user with their real HOME so checkout files and Go caches stay owned by them.
AS_USER  := $(if $(SUDO_USER),sudo -H -u $(SUDO_USER) env PATH="$$PATH" SUDO_USER="$(SUDO_USER)" DISPLAY="$$DISPLAY" XAUTHORITY="$$XAUTHORITY",)
RUN_ROOT := $(if $(filter 0,$(shell id -u)),,sudo)

# Fail fast if the Go toolchain is missing — every build target needs it (an
# -install checks its own system deps at runtime). Not surfaced in help.
test-deps:
	@command -v go >/dev/null 2>&1 || { echo "error: Go toolchain not found. Install Go 1.26+ (see README) and retry." >&2; exit 1; }

all: ensure-init install ## Init (if needed), build, and install

ensure-init:
	@if [ ! -f conf/conf.yaml ]; then $(MAKE) init; fi

# Internal build step (dependency of install / full-install); not surfaced in help.
build-all: test-deps
	$(AS_USER) go build $(GOLDFLAGS) -o glocker ./cmd/glocker
	$(AS_USER) go build $(GOLDFLAGS) -o glocklock ./cmd/glocklock
	$(AS_USER) go build $(GOLDFLAGS) -o glockpeek ./cmd/glockpeek
	$(AS_USER) go build $(GOLDFLAGS) -o glockdoc ./cmd/glockdoc


init: test-deps ## Generate conf/conf.yaml from the sample (fills in your login; keeps comments; won't overwrite)
	$(AS_USER) go run ./cmd/glocker -init

edit-dev: ## Run the -edit editor on conf/conf.yaml without root (saves to <file>.new)
	go run ./cmd/configtui -nogate conf/conf.yaml

install: build-all ## Rebuild and reinstall (in-place; stops+swaps+restarts the daemon)
	$(RUN_ROOT) ./glocker -install
	@if [ -n "$(SUDO_USER)" ]; then \
		echo "Note: if your shell lacks the 'glocker' group, run 'newgrp glocker' (or log out/in) before running 'glocker -status' without sudo."; \
	else \
		id -nG | tr ' ' '\n' | grep -qx glocker || echo "Note: current shell lacks 'glocker' group; run 'newgrp glocker' (or log out/in) before running 'glocker -status' without sudo."; \
	fi


full-install: install ## Alias for install (external blocklists were removed in favor of browser policies)


test: ## Run tests
	go test ./...

# ── Deploy: push updated artifacts to the already-provisioned VPS over SSH. ──
# Mirrors the install targets: `deploy-full` is the whole thing (like
# `full-install`); the rest ship one piece each (like `install`). One-time host
# provisioning — caddy, the service user, the landing page — is managed in a private ops
# repo (this repo is consumed there as a git subtree); see deploy/README.md.
#   make deploy-full DEPLOY_HOST=<node-ip>               # dashboard binary
#   make deploy                                          # dashboard binary
# (Deploy knobs — DEPLOY_HOST/USER, GLOCKPEEK_CONF — are defined up top.)

deploy-full: deploy ## Full deploy: dashboard binary

# Apply DB migrations as an EXPLICIT step, run BEFORE `deploy` — the hosted server
# no longer migrates on boot (N nodes would race on DDL). Installs the current
# config FIRST (so a rotated DB password is in place before we authenticate — the
# migrate binary reads the box's /etc/glocker/glockpeek.yaml), then ships a freshly
# built binary to a temp path and runs `-migrate`, without restarting the running
# service. Migrations are additive/backward-compatible, so the old code keeps
# serving on the new schema until `deploy` rolls the binary.
migrate: ## Apply DB migrations on the box (runs automatically before deploy; server no longer migrates on boot)
	@test -n "$(DEPLOY_HOST)" || { echo "set DEPLOY_HOST, e.g. make migrate DEPLOY_HOST=<node-ip>"; exit 1; }
	@test -f $(GLOCKPEEK_CONF) || { echo "$(GLOCKPEEK_CONF) not found (gitignored server config with secrets) — create it from conf/glockpeek.yaml.sample"; exit 1; }
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o dist/glockpeek ./cmd/glockpeek
	scp $(SSH_OPTS) dist/glockpeek $(DEPLOY_USER)@$(DEPLOY_HOST):/tmp/glockpeek.migrate
	scp $(SSH_OPTS) $(GLOCKPEEK_CONF) $(DEPLOY_USER)@$(DEPLOY_HOST):/tmp/glockpeek.yaml.new
	ssh $(SSH_OPTS) $(DEPLOY_USER)@$(DEPLOY_HOST) 'sudo install -o root -g glockpeek -m 0640 /tmp/glockpeek.yaml.new /etc/glocker/glockpeek.yaml && sudo -u glockpeek /tmp/glockpeek.migrate -migrate && rm -f /tmp/glockpeek.migrate /tmp/glockpeek.yaml.new'

deploy: migrate ## Migrate the DB (idempotent), then deploy the glockpeek binary + server config to the VPS
	@test -n "$(DEPLOY_HOST)" || { echo "set DEPLOY_HOST, e.g. make deploy DEPLOY_HOST=<node-ip>"; exit 1; }
	@test -f $(GLOCKPEEK_CONF) || { echo "$(GLOCKPEEK_CONF) not found (gitignored server config with secrets) — create it from conf/glockpeek.yaml.sample"; exit 1; }
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o dist/glockpeek ./cmd/glockpeek
	scp $(SSH_OPTS) dist/glockpeek $(DEPLOY_USER)@$(DEPLOY_HOST):/tmp/glockpeek.new
	scp $(SSH_OPTS) $(GLOCKPEEK_CONF) $(DEPLOY_USER)@$(DEPLOY_HOST):/tmp/glockpeek.yaml.new
	ssh $(SSH_OPTS) $(DEPLOY_USER)@$(DEPLOY_HOST) 'sudo install -m 0755 /tmp/glockpeek.new /usr/local/bin/glockpeek && sudo install -o root -g glockpeek -m 0640 /tmp/glockpeek.yaml.new /etc/glocker/glockpeek.yaml && rm -f /tmp/glockpeek.new /tmp/glockpeek.yaml.new && sudo systemctl restart glockpeek && sleep 2 && systemctl is-active glockpeek'

# Ship the curated Glocker starter rules (tags.json, hosted-only + gitignored)
# and load them into the default-rules template so NEW accounts seed from them.
# Idempotent (replaces the table); run after `deploy` (needs the new binary's
# -import-rules). Existing accounts are untouched. glockpeek reads the DB DSN
# from /etc/glocker/glockpeek.yaml, so no -db/-driver needed on the box.
deploy-rules:
	@test -n "$(DEPLOY_HOST)" || { echo "set DEPLOY_HOST"; exit 1; }
	@test -f $(TAGS_FILE) || { echo "$(TAGS_FILE) not found (hosted-only asset, gitignored)"; exit 1; }
	scp $(SSH_OPTS) $(TAGS_FILE) $(DEPLOY_USER)@$(DEPLOY_HOST):/tmp/glocker-tags.json
	ssh $(SSH_OPTS) $(DEPLOY_USER)@$(DEPLOY_HOST) 'sudo /usr/local/bin/glockpeek -import-rules /tmp/glocker-tags.json && rm -f /tmp/glocker-tags.json'

# ── Database backup ──────────────────────────────────────────
# Restore relies on DigitalOcean's managed database backups; this is a local
# pg_dump for debugging/inspection of data that can't be re-synced from the agent
# logs (accounts, tokens, the key vault, rules, tag colours, the ignore overlay).
# Dumps carry sensitive data (argon2 hashes, the wrapped master key), so
# DB_BACKUP_DIR (defined up top) is gitignored. With DB_DSN set (the managed DB),
# pg_dump runs on the node against it, so the node needs postgresql-client; with
# DB_DSN empty it falls back to a postgres running on the box itself.

db-backup: ## Pull a compressed pg_dump of the glockpeek DB to DB_BACKUP_DIR (local, gitignored)
	@test -n "$(DEPLOY_HOST)" || { echo "set DEPLOY_HOST"; exit 1; }
	@mkdir -p $(DB_BACKUP_DIR)
	@f="$(DB_BACKUP_DIR)/glockpeek-$$(date -u +%Y%m%dT%H%M%SZ).dump"; \
	 if [ -n "$(DB_DSN)" ]; then \
	   dump="pg_dump -Fc '$(DB_DSN)'"; \
	 else \
	   dump="sudo -u postgres pg_dump -Fc glockpeek"; \
	 fi; \
	 ssh $(SSH_OPTS) $(DEPLOY_USER)@$(DEPLOY_HOST) "$$dump" > "$$f" && \
	 echo "saved $$f ($$(du -h "$$f" | cut -f1))"


# ── Release: signed binaries for a GitHub release (source stays the main path). ──
# Builds static linux/amd64 binaries + a SHA256SUMS file, then signs SHA256SUMS
# with minisign using your OFFLINE key — so a download verifies against a key that
# lives on no server. Signature covers the checksums; the checksums cover the
# binaries. Sigstore/keyless is deferred (it only pays off with CI).
#
# One-time setup:
#   minisign -G -s ~/.minisign/glocker.key -p minisign.pub   # generate your keypair
#   # commit minisign.pub, paste it into the README, publish at glockerapp.com/minisign.pub
# Per release — the version comes from the git tag (VERSION is git describe):
#   git tag -a v0.1.1 -m v0.1.1  # on the clean commit being released
#   make release                 # refuses unless HEAD is exactly on a tag; prompts for your key passphrase
#   # then upload dist/release/* to the GitHub release (the command is printed)
# Point at a different key with MINISIGN_KEY=/path/to/key.
MINISIGN_KEY ?= $(HOME)/.minisign/glocker.key
RELEASE_DIR := dist/release
# Prebuilt install tarball (the curl|sh path): binaries + conf sample + extras +
# the packed install.sh, so it installs with no Go and no source tree. It rides
# the same SHA256SUMS + minisign signature as the binaries.
TARBALL_NAME  := glocker-$(VERSION)-linux-amd64
TARBALL       := $(TARBALL_NAME).tar.gz
# Stage the binaries in $(1) with the conf sample, extras and install.sh, and
# pack $(1)/$(TARBALL). Shared by release and dev-tarball.
define pack_tarball
	rm -rf $(1)/$(TARBALL_NAME) && mkdir -p $(1)/$(TARBALL_NAME)/conf/conf.d $(1)/$(TARBALL_NAME)/extras $(1)/$(TARBALL_NAME)/extensions
	@# glockpeek (the local tracker/dashboard) is left out — it's ~half the size and
	@# hosted users sync to my.glockerapp.com. Self-hosters build it from source.
	cp $(1)/glocker $(1)/glocklock $(1)/glockdoc $(1)/$(TARBALL_NAME)/
	cp conf/conf.yaml.sample $(1)/$(TARBALL_NAME)/conf/
	cp conf/conf.d/personal-domains.yaml.sample $(1)/$(TARBALL_NAME)/conf/conf.d/
	cp extras/glocker.service extras/lock-background.png $(1)/$(TARBALL_NAME)/extras/
	@# Usage-tracking bridges for GNOME/Wayland and KDE/KWin: glocker -install copies
	@# them into the desktop user's home (relative to this tarball root), so without
	@# them a curl|sh install can't track windows on GNOME or KDE.
	cp -r extensions/gnome extensions/kwin $(1)/$(TARBALL_NAME)/extensions/
	install -m 0755 scripts/install.sh $(1)/$(TARBALL_NAME)/install.sh
	tar -C $(1) -czf $(1)/$(TARBALL) $(TARBALL_NAME)
	rm -rf $(1)/$(TARBALL_NAME)
endef

release: ## Build + checksum + minisign the release binaries from the tag on HEAD (needs minisign + your key)
	@command -v minisign >/dev/null || { echo "install minisign first — https://jedisct1.github.io/minisign/"; exit 1; }
	@git describe --tags --exact-match HEAD >/dev/null 2>&1 || { echo "HEAD isn't tagged — tag the release commit first: git tag -a vX.Y.Z -m vX.Y.Z"; exit 1; }
	@case "$(VERSION)" in *-dirty) echo "uncommitted changes — commit or stash before releasing $(VERSION)"; exit 1;; esac
	rm -rf $(RELEASE_DIR) && mkdir -p $(RELEASE_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o $(RELEASE_DIR)/glocker   ./cmd/glocker
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o $(RELEASE_DIR)/glocklock ./cmd/glocklock
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o $(RELEASE_DIR)/glockpeek ./cmd/glockpeek
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o $(RELEASE_DIR)/glockdoc  ./cmd/glockdoc
	$(call pack_tarball,$(RELEASE_DIR))
	cd $(RELEASE_DIR) && sha256sum glocker glocklock glockpeek glockdoc $(TARBALL) > SHA256SUMS
	minisign -Sm $(RELEASE_DIR)/SHA256SUMS -s $(MINISIGN_KEY)
	@echo "✓ signed $(VERSION) — publish with:"
	@echo "  gh release create $(VERSION) $(RELEASE_DIR)/* -R glocker-app/glocker --target master --title $(VERSION)"

DEV_DIR := dist/dev
dev-tarball: test-deps ## Build an unsigned install tarball into dist/dev (for VM tests)
	rm -rf $(DEV_DIR) && mkdir -p $(DEV_DIR)
	for b in glocker glocklock glockdoc; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOLDFLAGS) -trimpath -o $(DEV_DIR)/$$b ./cmd/$$b || exit 1; done
	$(call pack_tarball,$(DEV_DIR))
	@echo "✓ $(DEV_DIR)/$(TARBALL)"
