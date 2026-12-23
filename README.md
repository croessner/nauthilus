[![Release Build](https://github.com/croessner/nauthilus/actions/workflows/build-stable.yaml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/build-stable.yaml)
[![Unit Tests](https://github.com/croessner/nauthilus/actions/workflows/unit_tests.yaml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/unit_tests.yaml)
[![Guardrails](https://github.com/croessner/nauthilus/actions/workflows/guardrails.yaml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/guardrails.yaml)
[![Lua Plugin Tests](https://github.com/croessner/nauthilus/actions/workflows/lua_plugins_unit_tests.yaml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/lua_plugins_unit_tests.yaml)
[![Govulncheck](https://github.com/croessner/nauthilus/actions/workflows/govulncheck-main.yaml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/govulncheck-main.yaml)
[![CodeQL](https://github.com/croessner/nauthilus/actions/workflows/codeql.yml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/codeql.yml)
[![Docker Image](https://github.com/croessner/nauthilus/actions/workflows/docker-stable.yaml/badge.svg)](https://github.com/croessner/nauthilus/actions/workflows/docker-stable.yaml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev/)

![](static/img/logo_nauthilus.png "Logo Nauthilus")

# Nauthilus

Nauthilus is an open source policy engine for authentication and authorization, written in Go. It decides every login
for your mail servers, web apps and APIs in one place.

When IMAP, SMTP, web apps and APIs each check logins on their own, brute-force protection, MFA and access rules drift
apart from service to service. Nauthilus takes the facts a service sends, adds identity, network reputation and login
history, applies your rules and returns allow, deny or a temporary failure.

**Website and documentation: [nauthilus.org](https://nauthilus.org)**

## Quick Start

You need Docker with the Compose plugin. The quickstart starts Nauthilus, Valkey and an OpenLDAP server with one demo
user:

```bash
cd contrib/quickstart
docker compose up -d --wait
curl -i -u quickstart:quickstart-secret http://127.0.0.1:9080/api/v1/auth/json \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice-secret","client_ip":"192.0.2.10","protocol":"imap"}'
```

Nauthilus answers `HTTP/1.1 200 OK` with `Auth-Status: OK` and Alice's LDAP attributes. With a wrong password it
answers `403 Forbidden`. [contrib/quickstart](contrib/quickstart/README.md) explains the files, and
[Getting started](https://nauthilus.org/docs/about/getting-started) turns the demo into your own setup.

## What You Get

- One decision for IMAP, POP3, SMTP, HTTP, OIDC and SAML logins
- Brute-force protection, realtime blocklists and leaked-password checks on every protocol
- A built-in OIDC and SAML 2.0 identity provider with consent, TOTP, WebAuthn and recovery codes
- LDAP, Active Directory, Lua and remote backends, with Redis-backed caches
- Declarative policies per checkpoint, with an observe mode before they enforce
- Prometheus metrics, OpenTelemetry tracing and Grafana dashboards for every decision

## Table of Contents

- [Overview](#overview)
- [Core Features](#core-features)
- [Architecture at a Glance](#architecture-at-a-glance)
- [Project Layout](#project-layout)
- [Build and Test](#build-and-test)
- [Documentation](#documentation)
- [Community](#community)
- [Support Nauthilus](#support-nauthilus)
- [Commercial Support](#commercial-support)
- [License](#license)

## Overview

Nauthilus can be used as a central authentication service for infrastructure components such as mail servers, reverse proxies, and web applications. At the same time, it can act as a full identity provider with browser-based login and consent flows.

Typical use cases include:

- Central authentication for IMAP, SMTP, and HTTP-facing services
- LDAP-backed or Lua-driven authentication and authorization decisions
- OIDC and SAML identity provider flows for modern applications
- MFA enforcement with TOTP, WebAuthn, and recovery codes
- Token, session, and flow state management with Redis

## Core Features

- Integrated IdP with OIDC and SAML 2.0 support
- OIDC discovery, JWKS, userinfo, introspection, logout, device authorization, and consent flows
- SAML SSO and SLO support
- MFA with TOTP, WebAuthn, and recovery codes
- LDAP integration for identity and credential lookups
- Lua extensibility for custom backends, hooks, filters, and actions
- Redis-backed flow, session, and token storage
- Prometheus metrics and OpenTelemetry instrumentation
- Bundled test clients and contrib tooling for OIDC, SAML, IMAP, SMTP, LDAP, and Grafana

## Architecture at a Glance

- `server/` contains the main Nauthilus service
- `client/` contains a CSV-driven test and load client
- `contrib/oidctestclient/` and `contrib/saml2testclient/` provide protocol-specific test clients
- `server/lua-plugins.d/` contains reusable Lua modules and plugin entry points
- `IDP.md` documents the integrated identity provider in more detail

## Project Layout

```text
.
├── server/                 Main server
├── client/                 CSV-driven test/load client
├── internal/               Internal helpers and copied Lua module libraries
├── contrib/                Additional tools, demos, and integrations
├── static/                 Static UI assets
├── testdata/               Test fixtures
├── IDP.md                  Integrated IdP documentation
├── Makefile                Common build and test targets
└── README.md               Project overview
```

## Build and Test

Requirement: Go 1.27.5, and golangci-lint 2.16.0 for the local guardrails

Build the main binaries:

```bash
make build
make build-client
```

Without a checkout, `go install` builds a released version:

```bash
GOEXPERIMENT=runtimesecret go install github.com/croessner/nauthilus/v4/server@latest
GOEXPERIMENT=runtimesecret go install github.com/croessner/nauthilus/v4/client@latest
```

Go names the binaries `server` and `client` after their directories and puts them into `$(go env GOPATH)/bin`; rename
them as you like. The module path is `github.com/croessner/nauthilus/v4`, and any Go 1.27 release works; an older Go
from 1.21 on downloads the matching toolchain itself. This installs the binary only, not the files from `static/` and
`server/lua-plugins.d/`, and such a binary refuses native Go plugins, which need the build identity that `make build`
sets.

`GOEXPERIMENT=runtimesecret` lets the Go runtime erase temporary copies of secrets on Linux (amd64 and arm64). The
build also works without it, and the server then logs a warning at startup. The release packages, the container
images, and the Makefile always set it.

Run tests:

```bash
GOEXPERIMENT=runtimesecret make test
GOEXPERIMENT=runtimesecret make race
```

Run the local guardrails:

```bash
make guardrails
```

The lint step checks only code changed since `GOLANGCI_NEW_FROM_REV` (default `HEAD`, which means uncommitted
changes). To include local commits as well, name the pushed base:

```bash
make lint GOLANGCI_NEW_FROM_REV=origin/features
```

## Documentation

- [LDAP identity lookup cache](server/docs/identity_cache.md): optional caching for passwordless identity requests.

- Project website: [https://nauthilus.org](https://nauthilus.org)
- Website/documentation repository: [https://github.com/croessner/nauthilus-website](https://github.com/croessner/nauthilus-website)
- Integrated IdP manual: [IDP.md](IDP.md)
- Test client documentation: [client/README.md](client/README.md)
- Lua plugin notes: [server/lua-plugins.d/README.md](server/lua-plugins.d/README.md)
- v4 module and consumer migration: [server/docs/v4_module_migration.md](server/docs/v4_module_migration.md)
- Backend health checks: [server/docs/backend_health_checks.md](server/docs/backend_health_checks.md)
- Health endpoints and Kubernetes probes: [server/docs/health_endpoints.md](server/docs/health_endpoints.md)
- Policy configuration hard-cut and manual migration guide: [server/docs/policy_configuration_migration.md](server/docs/policy_configuration_migration.md)
- Policy Decision Service operations guide: [server/docs/policy_operations.md](server/docs/policy_operations.md)
- Load-test error classification and logging: [server/docs/load_test_observability.md](server/docs/load_test_observability.md)
- NOTICE field filtering: [server/docs/notice_logging.md](server/docs/notice_logging.md)
- Redis keyspace reference: [server/docs/development/redis_keyspace.md](server/docs/development/redis_keyspace.md)
- ClickHouse data model reference: [server/docs/development/clickhouse_data_model.md](server/docs/development/clickhouse_data_model.md)
- Policy HTTP client guide: [server/openapi/client/README.md](server/openapi/client/README.md)
- Policy gRPC client guide: [api/policy/v1/README.md](api/policy/v1/README.md)

## Community

Mailing lists are available at:

[https://lists.nauthilus.org](https://lists.nauthilus.org)

## Support Nauthilus

Nauthilus is maintained as an open source project. If it saves you time or runs in your infrastructure, you can support ongoing development through:

- GitHub Sponsors: [one-time or recurring sponsorships](https://github.com/sponsors/croessner)
- PayPal: [one-time or recurring donations](https://www.paypal.com/donate/?hosted_button_id=3XLD5KEJD7AQ8)

Sponsorships and donations are appreciated, but never required to use Nauthilus under the GPLv3 license.

## Commercial Support

Commercial support for Nauthilus is available for integration, customization, deployment guidance, and production troubleshooting.

For commercial inquiries, contact [support@nauthilus.com](mailto:support@nauthilus.com) or visit [https://nauthilus.org](https://nauthilus.org).

## License

This project is licensed under the GPLv3 License. See the [LICENSE](LICENSE) file for details.
