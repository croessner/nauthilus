OUTPUT := nauthilus/bin/nauthilus
CLIENT_OUTPUT := nauthilus/bin/nauthilus-client
OIDCTESTCLIENT_OUTPUT := nauthilus/bin/oidctestclient
SAML2TESTCLIENT_OUTPUT := nauthilus/bin/saml2testclient
ENCRYPTION_SECRET_DECODER_OUTPUT := nauthilus/bin/encryption-secret-decoder
HEALTHCHECK_OUTPUT := nauthilus/bin/nauthilus-healthcheck
GIT_TAG=$(shell git describe --tags --abbrev=0)
GIT_COMMIT=$(shell git rev-parse --short HEAD)
SBOM_OUTPUT_DIR ?= sbom
SBOM_OUTPUT_PREFIX ?= nauthilus
SBOM_DOCKER_IMAGE ?= ghcr.io/croessner/nauthilus:latest
SBOM_DOCKER_PULL ?= true
SBOM_SYFT_VERSION ?= v1.16.0
PROMPT_SOURCE ?= .junie/guidelines.md
PROMPT_TARGET ?= AGENTS.md
GOLANGCI_NEW_FROM_REV ?= HEAD
NAUTHILUS_CONF_DIR ?= /etc/nauthilus
NAUTHILUS_PLUGINS_DIR ?= /usr/local/share/nauthilus/lua-plugins.d
GOVULNCHECK ?= govulncheck
GOVULNCHECK_VERSION ?= 1.7.0
GOLANGCI_LINT ?= golangci-lint
# The release image owns the list of bundled native plugins; local checks read it from there.
BUNDLED_NATIVE_PLUGINS ?= $(shell sed -n 's/^ARG BUNDLED_NATIVE_PLUGINS="\(.*\)"$$/\1/p' Dockerfile)
NATIVE_PLUGINS_CHECK_DIR ?= temp/native-plugins-check
# The release image is built for these Linux architectures; the dynlink check compiles the plugins for each of them.
NATIVE_PLUGIN_ARCHES ?= amd64 arm64
GOLANGCI_LINT_VERSION ?= 2.16.0

export GOEXPERIMENT := runtimesecret

# internal/thirdparty holds generated copies of upstream libraries; vet, fix, and lint leave them as they are.
GO_PACKAGES = $(shell GOEXPERIMENT=$(GOEXPERIMENT) go list ./... | grep -Ev '/vendor/|/internal/thirdparty/')
GO_PACKAGE_DIRS = $(patsubst $(CURDIR)/%,./%,$(shell GOEXPERIMENT=$(GOEXPERIMENT) go list -f '{{.Dir}}' $(GO_PACKAGES)))
# Documented maintainer exceptions to the release vulnerability gate. Each entry must name a non-server tool whose
# finding has no upstream fix. contrib/saml2testclient is the SAML SP test tool of the E2E stacks; it reaches
# crewjam/saml ServiceProvider.ParseResponse (GO-2026-6909, no fixed version), which the server never calls.
GOVULNCHECK_EXCLUDED_PACKAGES = github.com/croessner/nauthilus/v4/contrib/saml2testclient
GOVULNCHECK_PACKAGES = $(filter-out $(GOVULNCHECK_EXCLUDED_PACKAGES),$(GO_PACKAGES))
CONFIG_EXPANSION_LDFLAGS := -X github.com/croessner/nauthilus/v4/server/config.nauthilusConfDir=$(NAUTHILUS_CONF_DIR) -X github.com/croessner/nauthilus/v4/server/config.nauthilusPluginsDir=$(NAUTHILUS_PLUGINS_DIR)

.PHONY: all fix vet test race msan build build-client build-oidctestclient build-saml2testclient build-encryption-secret-decoder build-healthcheck clean install uninstall sbom validate-templates install-hooks sync-prompts sync-prompts-check policy-check makefile-package-scope-check release-contract-check generate-vim-syntax generate-vim-syntax-check generate-grpc-proto generate-grpc-proto-check grpc-proto-compatibility-check generate-grpc-auth-proto generate-openapi-bindings generate-openapi-bindings-check generate-openapi-management generate-openapi-management-check identity-proxy-e2e release-identity-proxy-e2e native-plugins-build-check native-plugins-dynlink-check govulncheck print-govulncheck-version release-guardrails guardrails

all: build build-client build-oidctestclient build-saml2testclient build-encryption-secret-decoder build-healthcheck

fix: ## Run go fix to apply automated code migrations
	go fix $(GO_PACKAGES)

vet: ## Run go vet for static analysis
	go vet $(GO_PACKAGES)

$(OUTPUT) $(CLIENT_OUTPUT) $(OIDCTESTCLIENT_OUTPUT) $(SAML2TESTCLIENT_OUTPUT) $(ENCRYPTION_SECRET_DECODER_OUTPUT) $(HEALTHCHECK_OUTPUT):
	mkdir -p $(dir $@)

test:
	go test -short $(GO_PACKAGES)

race:
	go test -race -short $(GO_PACKAGES)

msan:
	go test -msan -short $(GO_PACKAGES)

build: vet $(OUTPUT)
	NATIVE_ARTIFACT_LDFLAGS="$$(go run -mod=vendor ./scripts/native_artifact_fingerprint)" && \
	go build -mod=vendor -trimpath -v -ldflags "$$NATIVE_ARTIFACT_LDFLAGS -X main.buildTime=$(shell date -u +'%Y-%m-%dT%H:%M:%SZ') -X main.version=$(GIT_TAG)-$(GIT_COMMIT) $(CONFIG_EXPANSION_LDFLAGS)" -o $(OUTPUT) ./server

build-client: $(CLIENT_OUTPUT)
	go build -mod=vendor -trimpath -v -o $(CLIENT_OUTPUT) ./client

build-oidctestclient: $(OIDCTESTCLIENT_OUTPUT)
	go build -mod=vendor -trimpath -v -o $(OIDCTESTCLIENT_OUTPUT) ./contrib/oidctestclient

build-saml2testclient: $(SAML2TESTCLIENT_OUTPUT)
	go build -mod=vendor -trimpath -v -o $(SAML2TESTCLIENT_OUTPUT) ./contrib/saml2testclient

build-encryption-secret-decoder: $(ENCRYPTION_SECRET_DECODER_OUTPUT)
	go build -mod=vendor -trimpath -v -o $(ENCRYPTION_SECRET_DECODER_OUTPUT) ./contrib/encryption-secret-decoder

build-healthcheck: $(HEALTHCHECK_OUTPUT)
	go build -mod=vendor -trimpath -v -o $(HEALTHCHECK_OUTPUT) ./docker-healthcheck

sbom: ## Generate SBOMs (source and Docker image)
	./scripts/sbom.sh \
		--output-dir $(SBOM_OUTPUT_DIR) \
		--output-prefix $(SBOM_OUTPUT_PREFIX) \
		--source-dir . \
		--docker-image $(SBOM_DOCKER_IMAGE) \
		--docker-pull $(SBOM_DOCKER_PULL) \
		--syft-version $(SBOM_SYFT_VERSION)

clean: ## Remove previous build
	[ -x $(OUTPUT) ] && rm -f $(OUTPUT) || true
	[ -x $(CLIENT_OUTPUT) ] && rm -f $(CLIENT_OUTPUT) || true
	[ -x $(OIDCTESTCLIENT_OUTPUT) ] && rm -f $(OIDCTESTCLIENT_OUTPUT) || true
	[ -x $(SAML2TESTCLIENT_OUTPUT) ] && rm -f $(SAML2TESTCLIENT_OUTPUT) || true
	[ -x $(ENCRYPTION_SECRET_DECODER_OUTPUT) ] && rm -f $(ENCRYPTION_SECRET_DECODER_OUTPUT) || true
	[ -x $(HEALTHCHECK_OUTPUT) ] && rm -f $(HEALTHCHECK_OUTPUT) || true

install: build ## Install nauthilus binary and systemd service
	install -D -m 755 $(OUTPUT) /usr/local/sbin/nauthilus
	install -D -m 644 systemd/nauthilus.service /etc/systemd/system/nauthilus.service
	@echo "Installed nauthilus binary to /usr/local/sbin/nauthilus"
	@echo "Installed systemd service to /etc/systemd/system/nauthilus.service"
	@echo "You may need to run 'systemctl daemon-reload' to use the service"

uninstall: ## Uninstall nauthilus binary and systemd service
	rm -f /usr/local/sbin/nauthilus
	rm -f /etc/systemd/system/nauthilus.service
	@echo "Removed nauthilus binary from /usr/local/sbin/nauthilus"
	@echo "Removed systemd service from /etc/systemd/system/nauthilus.service"
	@echo "You may need to run 'systemctl daemon-reload' to apply changes"

validate-templates: ## Validate Go HTML templates for syntax errors
	go run scripts/validate-templates.go

generate-vim-syntax: ## Generate contrib/vim/syntax/nauthilus.vim from the canonical config dump
	python3 scripts/generate-vim-syntax.py

generate-vim-syntax-check: ## Verify that contrib/vim/syntax/nauthilus.vim is up to date
	python3 scripts/generate-vim-syntax.py --check

generate-grpc-proto: ## Generate committed gRPC API bindings
	./scripts/generate-grpc-proto.sh

generate-grpc-proto-check: ## Verify committed gRPC API bindings are up to date
	./scripts/generate-grpc-proto.sh --check

grpc-proto-compatibility-check: ## Verify public gRPC wire descriptors match the reviewed baseline
	./scripts/check-grpc-descriptor-compatibility.sh

generate-grpc-auth-proto: generate-grpc-proto ## Generate committed gRPC API bindings

generate-openapi-bindings: ## Generate committed OpenAPI model and client bindings
	./scripts/generate-openapi-bindings.sh

generate-openapi-bindings-check: ## Verify committed OpenAPI model and client bindings are up to date
	./scripts/generate-openapi-bindings.sh --check

generate-openapi-management: generate-openapi-bindings ## Generate committed OpenAPI management bindings

generate-openapi-management-check: generate-openapi-bindings-check ## Verify committed OpenAPI management bindings are up to date

identity-proxy-e2e: ## Run the split identity-proxy smoke profile
	contrib/identity-proxy-e2e/scripts/run.sh smoke

release-identity-proxy-e2e: ## Run the release E2E gate, emit a PGO candidate, and always remove its Compose stack
	@status=0; \
		cleanup() { \
			trap - EXIT HUP INT TERM; \
			cleanup_status=0; \
			contrib/identity-proxy-e2e/scripts/run.sh down || cleanup_status=$$?; \
			if [ "$$status" -eq 0 ]; then status=$$cleanup_status; fi; \
			exit "$$status"; \
		}; \
		trap cleanup EXIT; \
		trap 'status=129; cleanup' HUP; \
		trap 'status=130; cleanup' INT; \
		trap 'status=143; cleanup' TERM; \
		contrib/identity-proxy-e2e/scripts/run.sh down || status=$$?; \
		if [ "$$status" -eq 0 ]; then \
			NAUTHILUS_E2E_PGO=1 contrib/identity-proxy-e2e/scripts/run.sh smoke || status=$$?; \
		fi; \
		cleanup

print-govulncheck-version: ## Print the pinned govulncheck version used by local hooks and CI
	@echo $(GOVULNCHECK_VERSION)

govulncheck: ## Run Go vulnerability analysis across all packages except documented exceptions
	@command -v $(GOVULNCHECK) >/dev/null 2>&1 || { echo "govulncheck not found. Install it with: go install golang.org/x/vuln/cmd/govulncheck@v$(GOVULNCHECK_VERSION)"; exit 1; }
	$(GOVULNCHECK) $(GOVULNCHECK_PACKAGES)

release-guardrails: ## Run mandatory quality, vulnerability, reputation journal, and identity-proxy E2E gates
	$(MAKE) guardrails
	$(MAKE) govulncheck
	$(MAKE) reputation-worker-check
	$(MAKE) reputation-kafka-check
	$(MAKE) release-identity-proxy-e2e

install-hooks: ## Install Git hooks for development
	./scripts/install-hooks.sh

sync-prompts: ## Sync Junie prompt guidelines into AGENTS.md
	@test -f "$(PROMPT_SOURCE)" || { echo "Source file not found: $(PROMPT_SOURCE)"; exit 1; }
	cp "$(PROMPT_SOURCE)" "$(PROMPT_TARGET)"
	@echo "Synced $(PROMPT_SOURCE) -> $(PROMPT_TARGET)"

sync-prompts-check: ## Verify that AGENTS.md is in sync with .junie/guidelines.md
	@test -f "$(PROMPT_SOURCE)" || { echo "Source file not found: $(PROMPT_SOURCE)"; exit 1; }
	@test -f "$(PROMPT_TARGET)" || { echo "Target file not found: $(PROMPT_TARGET)"; exit 1; }
	@cmp -s "$(PROMPT_SOURCE)" "$(PROMPT_TARGET)" || { echo "$(PROMPT_TARGET) is out of sync with $(PROMPT_SOURCE). Run: make sync-prompts"; exit 1; }
	@echo "Prompt files are in sync"

policy-check: ## Validate mandatory policy documents and text markers
	./scripts/check-policy-docs.sh

makefile-package-scope-check: ## Verify package-wide Make targets exclude vendor and builds do not mutate sources
	python3 scripts/test_makefile_package_scope.py

.PHONY: check-go-toolchain-contract
check-go-toolchain-contract: ## Verify exact Go declarations and experiment propagation
	sh scripts/check-go-toolchain-contract.sh
	python3 scripts/test_go_toolchain_contract.py

release-contract-check: ## Verify release-major and public protobuf compatibility guard contracts
	python3 scripts/test_release_contracts.py

branch-image-tag-check: ## Verify which development image tag each branch publishes
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_branch_image_tag.py

.PHONY: branch-image-tag-check

admin-client-check: ## Test the standalone administrative Python client
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s contrib/client -p 'test_*.py'

.PHONY: admin-client-check

lint: ## Lint Go code changed since GOLANGCI_NEW_FROM_REV with the pinned golangci-lint (local and CI)
	@command -v $(GOLANGCI_LINT) >/dev/null 2>&1 || { echo "golangci-lint $(GOLANGCI_LINT_VERSION) not found. Install it and rerun make lint"; exit 1; }
	@$(GOLANGCI_LINT) version | grep -Eq 'version $(GOLANGCI_LINT_VERSION)([[:space:]]|$$)' || { echo "golangci-lint $(GOLANGCI_LINT_VERSION) is required"; $(GOLANGCI_LINT) version; exit 1; }
	$(GOLANGCI_LINT) run --new-from-rev=$(GOLANGCI_NEW_FROM_REV) --enable dupl --enable goconst --enable revive --enable govet --enable errcheck --enable gocyclo --enable funlen --enable unused $(GO_PACKAGE_DIRS)

.PHONY: lint

guardrails: admin-client-check branch-image-tag-check native-plugins-build-check native-plugins-dynlink-check static-reputation-conversion-check sync-prompts-check policy-check makefile-package-scope-check check-go-toolchain-contract release-contract-check generate-vim-syntax-check generate-grpc-proto-check grpc-proto-compatibility-check generate-openapi-bindings-check lint ## Run mandatory local quality gates
	go test -short $(GO_PACKAGES)

.PHONY: reputation-redis-check
reputation-redis-check:
	sh scripts/check-reputation-redis.sh

.PHONY: managed-store-etcd-check
managed-store-etcd-check: ## Run the managed resource store tests against a private etcd container
	sh scripts/check-managed-store-etcd.sh

native-plugins-build-check: ## Build the bundled native plugins with -buildmode=plugin like the release image
	@set -eu; \
	test -n "$(BUNDLED_NATIVE_PLUGINS)" || { echo "no bundled native plugins found in Dockerfile"; exit 1; }; \
	mkdir -p "$(CURDIR)/$(NATIVE_PLUGINS_CHECK_DIR)"; \
	pgo_flag="$$(sh scripts/native-pgo-flag.sh)"; \
	for plugin in $(BUNDLED_NATIVE_PLUGINS); do \
		echo "building native plugin $$plugin ($$pgo_flag)"; \
		(cd contrib/plugins/$$plugin && GOEXPERIMENT=runtimesecret go build -mod=vendor -tags=netgo -buildmode=plugin -trimpath "$$pgo_flag" -o "$(CURDIR)/$(NATIVE_PLUGINS_CHECK_DIR)/$$plugin.so" .); \
	done

# -buildmode=plugin compiles every package with -dynlink, which rejects assembly that a normal build accepts, and
# a host build sees only the host architecture. This compiles (without linking, which needs the target's C
# linker) every package of the bundled plugins for each release architecture. It compiles with CGO_ENABLED=0
# because no cross C compiler is needed then; that compiles the same files as the cgo image build only while no
# package of the plugin graph has cgo files, so the check first fails if one does.
native-plugins-dynlink-check: ## Compile the bundled native plugins with -dynlink for every release architecture
	@set -eu; \
	test -n "$(BUNDLED_NATIVE_PLUGINS)" || { echo "no bundled native plugins found in Dockerfile"; exit 1; }; \
	plugins="$(addprefix ./contrib/plugins/,$(BUNDLED_NATIVE_PLUGINS))"; \
	for arch in $(NATIVE_PLUGIN_ARCHES); do \
		cgo_packages="$$(GOOS=linux GOARCH=$$arch CGO_ENABLED=1 go list -mod=vendor -tags=netgo -deps \
			-f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' $$plugins)"; \
		if [ -n "$$cgo_packages" ]; then \
			echo "linux/$$arch: cgo packages in the plugin graph need a cgo cross build in this check:"; \
			echo "$$cgo_packages"; \
			exit 1; \
		fi; \
		echo "compiling native plugins for linux/$$arch with -dynlink"; \
		GOOS=linux GOARCH=$$arch CGO_ENABLED=0 go list -mod=vendor -tags=netgo -export -deps \
			-gcflags=all=-dynlink -asmflags=all=-dynlink -f '{{if .Error}}{{.Error}}{{end}}' $$plugins >/dev/null; \
	done

.PHONY: reputation-worker-check
reputation-worker-check:
	GOEXPERIMENT=runtimesecret $(GOLANGCI_LINT) run --new-from-rev=$(GOLANGCI_NEW_FROM_REV) --build-tags=reputation_worker ./contrib/plugins/reputation/...
	GOEXPERIMENT=runtimesecret go test -mod=vendor -tags=reputation_worker ./contrib/plugins/reputation -count=1

.PHONY: reputation-kafka-check
reputation-kafka-check:
	sh scripts/check-reputation-kafka.sh

.PHONY: static-reputation-conversion-check
static-reputation-conversion-check:
	python3 scripts/test_static_reputation_conversion.py
