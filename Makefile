GO ?= go
# SPA's pkg-config on recent distributions requests this exact compiler flag.
export CGO_CFLAGS_ALLOW := ^-fno-strict-overflow$$
TOOLS := $(CURDIR)/.tools

# The version of the product, given to each binary (scripts/version.sh):
# x.y.z-dev+revision, or x.y.z with RELEASE=1.
VERSION := $(shell bash scripts/version.sh)
LDFLAGS = -X github.com/osixia/atoll/contracts/buildinfo.version=$(VERSION)$(DEV_PUBLISHER_FLAG)
ifeq ($(VERSION),)
$(error No version: see scripts/version.sh)
endif

# The versions of distribution the packages of this build are built for
# (ARCHITECTURE.md 13.3), given to osixia-atoll-agent: id:release entries
# separated by commas, the release a VERSION_CODENAME or a VERSION_ID of
# /etc/os-release, such as DISTRIBUTIONS=debian:trixie. In an added session,
# a Linux of another version says it is not supported yet. Empty (make dev,
# tests): nothing is said.
DISTRIBUTIONS ?=
DISTRIBUTION_FLAG = $(if $(DISTRIBUTIONS), -X github.com/osixia/atoll/agent/internal/osrelease.declared=$(DISTRIBUTIONS))

# Out of a release, the builds trust the publisher osixia-dev with the key of
# this computer (scripts/dev-keys.sh, ARCHITECTURE.md 12.9), read when a
# recipe runs, after dev-keys made it.
ifneq ($(RELEASE),1)
DEV_KEYS := dev-keys
DEV_PUBLISHER_FLAG = $(if $(wildcard .osixia-atoll-dev-signing/publisher.pub), -X github.com/osixia/atoll/contracts/distribution.developmentKey=$(shell cat .osixia-atoll-dev-signing/publisher.pub))
endif

.PHONY: deps tools proto frontend build test check-project-deps proto-breaking check-gateway-deps check-fetch-deps install-dev-session dev-session dev-session-logs dev-quit dev dev-off dev-nested dev-vm recover-dev clean
.PHONY: guest-update-media dev-keys dev-islets islets preview packages release system-test system-packages system system-release

# The key of the publisher osixia-dev of this computer, made once.
dev-keys:
	OSIXIA_ATOLL_DEV_GO="$(GO)" bash scripts/dev-keys.sh

# Development station packages (Debian or Ubuntu); asks for sudo.
deps:
	bash scripts/install-deps.sh

tools:
	GOWORK=off $(GO) -C tools build -o $(TOOLS)/ github.com/bufbuild/buf/cmd/buf google.golang.org/protobuf/cmd/protoc-gen-go

proto: tools
	PATH=$(TOOLS):$$PATH $(TOOLS)/buf lint
	PATH=$(TOOLS):$$PATH $(TOOLS)/buf generate

FRONTEND := ui/frontend

# npm ci reinstalls every package: only when the lock file changes. npm
# writes node_modules/.package-lock.json at each install.
$(FRONTEND)/node_modules/.package-lock.json: $(FRONTEND)/package-lock.json
	cd $(FRONTEND) && npm ci --no-audit --no-fund

frontend: $(FRONTEND)/node_modules/.package-lock.json
	cd $(FRONTEND) && npm run build

build: frontend $(DEV_KEYS)
	mkdir -p bin
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -tags production -o bin/osixia-atoll-ui ./ui/cmd/osixia-atoll-ui
	# Static: built once for every distribution (ARCHITECTURE.md 13.3).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-guest-gateway ./ui/cmd/osixia-atoll-guest-gateway
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-viewer ./ui/cmd/osixia-atoll-viewer
	# Static: its confinement holds for each of its threads (ARCHITECTURE.md 12.9).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-fetch ./ui/cmd/osixia-atoll-fetch
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-guest-agent ./guest-agent/cmd/osixia-atoll-guest-agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-guest-agent-arm64 ./guest-agent/cmd/osixia-atoll-guest-agent
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS) -H=windowsgui' -o bin/osixia-atoll-guest-agent.exe ./guest-agent/cmd/osixia-atoll-guest-agent
	# Static: no library of the system (ARCHITECTURE.md 13.3).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)$(DISTRIBUTION_FLAG)' -o bin/osixia-atoll-agent ./agent/cmd/osixia-atoll-agent
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-swtpm ./agent/cmd/osixia-atoll-swtpm
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-audio ./agent/cmd/osixia-atoll-audio
	# Static: its confinement holds for each of its threads (ARCHITECTURE.md 10.1).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-sound-relay ./agent/cmd/osixia-atoll-sound-relay
	# Static too: started by systemd for osixia-atoll-agent, the vaults of the people
	# (ARCHITECTURE.md 6.0.1).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-vault ./agent/cmd/osixia-atoll-vault
	# Static: it runs in an empty root (ARCHITECTURE.md 11.7).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-file-relay ./agent/cmd/osixia-atoll-file-relay
	# Static: run in the ordinary session of the Linux, and as root by pkexec
	# (ARCHITECTURE.md 13.4).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll ./ui/cmd/osixia-atoll
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-recover ./agent/cmd/osixia-atoll-recover
	# Static: it erases the disk once nothing of the system is left (ARCHITECTURE.md 6.0).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-erase ./agent/cmd/osixia-atoll-erase
	# Static too: the installer of our ISO (ARCHITECTURE.md 6.0).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-install ./agent/cmd/osixia-atoll-install
	$(GO) build -trimpath -o .tools/osixia-atoll-dev-session ./ui/cmd/osixia-atoll-dev-session
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -tags production -o bin/osixia-atoll-islet ./ui/cmd/osixia-atoll-islet
	# Static: it copies itself into the build tree and into a test disk, where
	# it runs without the libraries of the computer (ARCHITECTURE.md 13.3).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-system ./system-builder/cmd/osixia-atoll-system
	# The tool of an organization that prepares its computers (ARCHITECTURE.md 6.0).
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-org ./system-builder/cmd/osixia-atoll-org
	# Signed with the key of this computer, out of a release only: a release
	# signs them with that of Osixia (make release).
	$(if $(DEV_KEYS),$(GO) run -ldflags '$(LDFLAGS)' ./system-builder/cmd/osixia-atoll-guest-packages --development --key .osixia-atoll-dev-signing/guest-update.key --linux-arm64 bin/osixia-atoll-guest-agent-arm64)

# The Debian packages of Osixia Atoll, into bin/deb (scripts/packages.sh,
# ARCHITECTURE.md 13.3): those whose files make build and make dev left in
# bin/, or PACKAGES="osixia-atoll-agent …".
packages: build
	bash scripts/packages.sh $(PACKAGES)

# One-time bootstrap for existing Linux/Windows guests, without rebuilding
# their disks. No private signing key is copied onto this installation disc.
guest-update-media: build
	rm -rf bin/guest-tools
	mkdir -p bin/guest-tools/guest-updates
	cp bin/osixia-atoll-guest-agent bin/osixia-atoll-guest-agent-arm64 bin/osixia-atoll-guest-agent.exe ui/internal/builder/guest/osixia-atoll-install-guest-agent.sh ui/internal/builder/guest/osixia-atoll-install-guest-agent.cmd ui/internal/builder/guest/osixia-atoll-install-guest-agent.ps1 ui/internal/builder/guest/osixia-atoll.ico ui/internal/builder/guest/LISEZMOI.txt ui/internal/builder/guest/osixia-atoll-send.py ui/internal/builder/guest/osixia-atoll-send.desktop ui/internal/builder/guest/osixia-atoll-send-files.desktop bin/guest-tools/
	cp bin/guest-updates/update-key.pub bin/guest-updates/linux-amd64.atupd bin/guest-updates/linux-arm64.atupd bin/guest-updates/windows-amd64.atupd bin/guest-tools/guest-updates/
	genisoimage -quiet -iso-level 3 -J -joliet-long -r -udf -V OSIXIA_ATOLL_TOOLS -o bin/guest-tools.iso bin/guest-tools

# A release of Osixia Atoll (ARCHITECTURE.md 13.3), as .github/workflows/
# release.yml makes it from its tag: with RELEASE=1 and GUEST_UPDATE_KEY, the
# file of the key of the guest updates, into RELEASE_DIR the islet builder
# without window, the guest service for Linux and Windows, their update
# packages signed with the sequence that follows the version, and SHA256SUMS.
RELEASE_DIR ?= bin/release
RELEASE_FILES := osixia-atoll-islet osixia-atoll-guest-agent osixia-atoll-guest-agent-arm64 osixia-atoll-guest-agent.exe update-key.pub linux-amd64.atupd linux-arm64.atupd windows-amd64.atupd
# x.y.z: x×1 000 000 + y×1 000 + z, checked by the signer.
RELEASE_SEQUENCE = $(shell v=$(VERSION); IFS=.; set -- $$v; echo $$(($$1 * 1000000 + $$2 * 1000 + $$3)))

release:
	@[ "$(RELEASE)" = 1 ] || { echo "make release: RELEASE=1 only." >&2; exit 1; }
	@[ -n "$(GUEST_UPDATE_KEY)" ] || { echo "make release: GUEST_UPDATE_KEY, the file of the key of the guest updates." >&2; exit 1; }
	rm -rf $(RELEASE_DIR)
	mkdir -p $(RELEASE_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -tags headless -o $(RELEASE_DIR)/osixia-atoll-islet ./ui/cmd/osixia-atoll-islet
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(RELEASE_DIR)/osixia-atoll-guest-agent ./guest-agent/cmd/osixia-atoll-guest-agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(RELEASE_DIR)/osixia-atoll-guest-agent-arm64 ./guest-agent/cmd/osixia-atoll-guest-agent
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS) -H=windowsgui' -o $(RELEASE_DIR)/osixia-atoll-guest-agent.exe ./guest-agent/cmd/osixia-atoll-guest-agent
	$(GO) run -trimpath -ldflags '$(LDFLAGS)' ./system-builder/cmd/osixia-atoll-guest-packages --key '$(GUEST_UPDATE_KEY)' --sequence $(RELEASE_SEQUENCE) \
		--linux $(RELEASE_DIR)/osixia-atoll-guest-agent --linux-arm64 $(RELEASE_DIR)/osixia-atoll-guest-agent-arm64 --windows $(RELEASE_DIR)/osixia-atoll-guest-agent.exe --directory $(RELEASE_DIR)
	cd $(RELEASE_DIR) && sha256sum $(RELEASE_FILES) >SHA256SUMS

# The system of our ISO in a release (system-builder/README.md), in the order
# of release.yml, each key given to the only step that signs with it:
#   system-test      the test of the second deployment, with the OSTree of
#                    the build virtual machine; no key, outside a release too
#   system-packages  the Debian packages of the system, with the guest
#                    updates signed by make release (GUEST_RELEASE)
#   system           the system, its UKIs and its ISO, signed with the keys of
#                    SYSTEM_KEYS, a directory as osixia-atoll-system keygen makes,
#                    without PK.key and KEK.key, kept offline
#   system-release   into SYSTEM_DIR, what is published: the ISO, its SHA-256
#                    signed with PUBLICATION_KEY, the inventories, the updates
SYSTEM_WORK ?= bin/system
SYSTEM_DIR ?= bin/system-release
SYSTEM_VMS := usbvm vpnvm fwvm netvm btvm convertvm
SYSTEM_UPDATE_URL ?= https://updates.atoll.osixia.net
GUEST_RELEASE ?= $(RELEASE_DIR)

system-test:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/osixia-atoll-system ./system-builder/cmd/osixia-atoll-system
	CGO_ENABLED=0 $(GO) test -c -trimpath -o bin/osixia-atoll-agent.test ./agent/cmd/osixia-atoll-agent
	bin/osixia-atoll-system test -work '$(SYSTEM_WORK)' -program bin/osixia-atoll-agent.test

# The interface and the viewer are built for the distribution they run on
# (ARCHITECTURE.md 13.3): forky, that of the system.
system-packages:
	@[ "$(RELEASE)" = 1 ] || { echo "make system-packages: RELEASE=1 only." >&2; exit 1; }
	@. /etc/os-release; [ "$$VERSION_CODENAME" = forky ] || { echo "make system-packages: on Debian forky only, not $$PRETTY_NAME." >&2; exit 1; }
	cd '$(GUEST_RELEASE)' && sha256sum --check --strict SHA256SUMS
	$(MAKE) build
	mkdir -p bin/guest-updates
	cd '$(GUEST_RELEASE)' && cp osixia-atoll-guest-agent osixia-atoll-guest-agent-arm64 osixia-atoll-guest-agent.exe '$(CURDIR)/bin/'
	cd '$(GUEST_RELEASE)' && cp update-key.pub linux-amd64.atupd linux-arm64.atupd windows-amd64.atupd '$(CURDIR)/bin/guest-updates/'
	for vm in $(SYSTEM_VMS); do bash scripts/build-$$vm.sh || exit 1; done
	bash scripts/vm.sh image portal
	bash scripts/packages.sh

system:
	@[ "$(RELEASE)" = 1 ] || { echo "make system: RELEASE=1 only." >&2; exit 1; }
	@[ -f "$(SYSTEM_KEYS)/system.key" ] || { echo "make system: SYSTEM_KEYS, the directory of the keys of the system and of its start." >&2; exit 1; }
	@[ -f "$(UPDATE_TRUST)" ] || { echo "make system: UPDATE_TRUST, the signed TUF bundle (osixia-atoll-system trust)." >&2; exit 1; }
	bin/osixia-atoll-system build -vm -iso -work '$(SYSTEM_WORK)' -key '$(SYSTEM_KEYS)/system.key' -version $(VERSION) -station bin/deb \
		-update-url '$(SYSTEM_UPDATE_URL)' -update-trust '$(UPDATE_TRUST)' -revoked-ukis system-builder/revoked-ukis

system-release:
	@[ "$(RELEASE)" = 1 ] || { echo "make system-release: RELEASE=1 only." >&2; exit 1; }
	@[ -f "$(PUBLICATION_KEY)" ] || { echo "make system-release: PUBLICATION_KEY, the file of the publication key of Osixia." >&2; exit 1; }
	bin/osixia-atoll-system release -work '$(SYSTEM_WORK)' -version $(VERSION) -station bin/deb -key '$(PUBLICATION_KEY)' -out '$(SYSTEM_DIR)'

test: check-project-deps check-gateway-deps check-fetch-deps $(FRONTEND)/node_modules/.package-lock.json
	bash scripts/tests/dev-workflow.sh
	bash scripts/tests/display-layout.sh
	bash scripts/tests/portal-versions.sh
	bash scripts/tests/sysvm-versions.sh
	@# The syntax of the AppArmor profiles of Atoll, against the abstractions of
	@# this computer, without loading them; skipped without apparmor_parser.
	@parser=$$(command -v apparmor_parser || echo /usr/sbin/apparmor_parser); \
	if test -x "$$parser"; then \
		for profile in agent/deploy/apparmor/osixia-atoll-* ui/deploy/apparmor/osixia-atoll-ui ui/deploy/apparmor/osixia-atoll-session; do "$$parser" -Q -K "$$profile" || exit 1; done; \
	else echo "apparmor_parser absent: AppArmor profiles not checked"; fi
	@# The profile of the viewer, in its project.
	@parser=$$(command -v apparmor_parser || echo /usr/sbin/apparmor_parser); \
	! test -x "$$parser" || "$$parser" -Q -K ui/deploy/apparmor/osixia-atoll-viewer
	cd $(FRONTEND) && npm run typecheck
	cd $(FRONTEND) && npm test
	$(GO) vet ./contracts/... ./ui/... ./agent/... ./guest-agent/... ./system-builder/...
	$(GO) test -race ./contracts/... ./ui/... ./agent/... ./guest-agent/... ./system-builder/...

# The projects depend on one another only through contracts (ARCHITECTURE.md
# 3), tests included; contracts and the guest agent also as built for Windows.
check-project-deps:
	@for target in contracts:linux agent:linux ui:linux guest-agent:linux system-builder:linux contracts:windows guest-agent:windows; do \
		project=$${target%%:*}; \
		deps=$$(GOOS=$${target##*:} $(GO) list -deps -test ./$$project/...) || exit 1; \
		bad=$$(echo "$$deps" | grep '^github\.com/osixia/atoll/' | grep -v -E "^github\.com/osixia/atoll/($$project|contracts)(/|$$)" | sort -u); \
		if [ -n "$$bad" ]; then echo "$$target: depends on another project than contracts:"; echo "$$bad"; exit 1; fi; \
	done

# The Protobuf contracts stay compatible with PROTO_AGAINST (ARCHITECTURE.md 3),
# by default the last commit: a field removed is reserved, never reused.
PROTO_AGAINST ?= .git\#ref=HEAD
proto-breaking: tools
	$(TOOLS)/buf breaking --against '$(PROTO_AGAINST)'

# The guest gateway parses guest bytes: it may only link the guest agent contract,
# its internal contract, Protobuf and the standard library.
check-gateway-deps:
	@bad=$$($(GO) list -deps ./ui/cmd/osixia-atoll-guest-gateway | grep '\.' | grep -v -E '^(google\.golang\.org/protobuf/|github\.com/osixia/atoll/contracts/|github\.com/osixia/atoll/ui/(cmd/osixia-atoll-guest-gateway|internal/(gateway|gatewayproto/v1|seqpacket))$$|vendor/)'); \
	if [ -n "$$bad" ]; then echo "osixia-atoll-guest-gateway: unexpected dependencies:"; echo "$$bad"; exit 1; fi

# The downloader reads what servers send: the standard library, x/sys for
# its confinement, strict JSON and the bounded protocols of the agent, never
# the cryptography of the messages of the MDM (contracts/mdmexchange).
check-fetch-deps:
	@bad=$$(CGO_ENABLED=0 $(GO) list -deps ./ui/cmd/osixia-atoll-fetch | grep '\.' | grep -v -E '^(crypto/internal/|golang\.org/x/sys/unix|google\.golang\.org/protobuf/|github\.com/osixia/atoll/contracts/(strictjson|strict|frame|systemfetch|mdmfetch|mdmexchange/wire|gen/go/osixia/atoll/(systemfetch|mdmfetch)/v1)$$|github\.com/osixia/atoll/ui/(cmd/osixia-atoll-fetch|internal/fetch)$$|vendor/)'); \
	if [ -n "$$bad" ]; then echo "osixia-atoll-fetch: unexpected dependencies:"; echo "$$bad"; exit 1; fi

# Main workflow: prepare what changed, then reload the development session or
# open the prototype in a nested desktop. Never run make itself as root.
dev: $(DEV_KEYS)
	OSIXIA_ATOLL_DEV_GO="$(GO)" OSIXIA_ATOLL_DEV_LDFLAGS="$(LDFLAGS)" bash scripts/dev-workflow.sh run

# Restore the ordinary computer and remove Atoll's system integration.
dev-off:
	bash scripts/dev-workflow.sh off

# Advanced UI-only prototype, without real environments.
dev-nested: build
	bash scripts/dev.sh

# Separate login entry with persistent development tools, beside the session
# Osixia Atoll that make dev installs by its package. Only installation asks
# for sudo; rebuild/restart never touches osixia-atoll-agent or the system VMs.
install-dev-session: $(DEV_KEYS)
	OSIXIA_ATOLL_DEV_GO="$(GO)" OSIXIA_ATOLL_DEV_LDFLAGS="$(LDFLAGS)" bash scripts/dev-session.sh install

dev-session: $(DEV_KEYS)
	OSIXIA_ATOLL_DEV_GO="$(GO)" OSIXIA_ATOLL_DEV_LDFLAGS="$(LDFLAGS)" bash scripts/dev-session.sh reload

dev-session-logs:
	bash scripts/dev-session.sh logs

# The screens outside the window of Osixia Atoll (start, locked screen,
# shutdown) in a browser, with answers played by the page: nothing reaches
# osixia-atoll-ui nor osixia-atoll-agent.
preview: frontend
	cd $(FRONTEND) && npm run preview

# Gives the hardware back to the PC, then closes Atoll — développement.
dev-quit:
	bash scripts/dev-session.sh quit

# The real host settings, with the VMs of the environments under the bars:
# the home page chooses the one shown.
dev-vm: build
	bash scripts/dev.sh --vm

# The islets of development, built from their recipes (ISLETS=folder), those
# that changed (REBUILD=all or REBUILD="debian,internet" all the same),
# signed by osixia-dev, in the folder of the files to add
# (scripts/dev-islets.sh).
# In "make islets private", both goals share a single publication.
islets: dev-islets
ifneq ($(filter islets,$(MAKECMDGOALS)),)
.PHONY: private
private: islets
ifneq ($(filter private,$(MAKECMDGOALS)),)
dev-islets: ISLETS ?= $(if $(wildcard ../islets-private/.),../islets-private,$(HOME)/Workspace/gitlab.osixia.net/atoll/islets-private)
endif
endif

dev-islets: build
	ISLETS="$(ISLETS)" REBUILD="$(REBUILD)" bash scripts/dev-islets.sh

# Puts the development computer back as it was without Osixia Atoll.
recover-dev:
	sudo bash scripts/recover-dev.sh

clean:
	rm -rf bin ui/frontend/dist
