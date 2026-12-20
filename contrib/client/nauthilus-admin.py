#!/usr/bin/env python3
"""Command-line client for Nauthilus REST backchannel operations."""

from __future__ import annotations

import argparse
import base64
import contextlib
import getpass
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import signal
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, replace as dataclass_replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

DEFAULT_URL = "https://nauthilus.example.invalid"
DEFAULT_SCOPES = "nauthilus:authenticate nauthilus:admin nauthilus:security"
DEFAULT_TIMEOUT = 15.0

ACCOUNT_RESOLUTION_MAPPING = "account_mapping"
TENANT_OPTION = "--tenant"
TENANT_HEADER = "X-Nauthilus-Tenant"
WEBAUTHN_DEVICES_PATH = "/api/v1/mfa-backchannel/webauthn/devices"
TENANT_FLUSH_HELP = "restrict the flush to one tenant (default: every tenant)"

REPUTATION_KINDS = ("ip", "network", "asn", "dns_domain", "account", "service")
REPUTATION_BANDS = ("blocked", "trusted", "neutral")
REPUTATION_MAX_TTL = 31536000
REPUTATION_MAX_BODY = 4096
REPUTATION_IDENTIFIER = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
REPUTATION_IMPORT_SCHEMA = "reputation-static-import.v1"
REPUTATION_IMPORT_KEYS = frozenset(("schema", "overrides", "ip_override_networks", "identity_contracts", "policy_rules"))
REPUTATION_IMPORT_ENTRY_KEYS = frozenset(
    ("kind", "subject", "band", "reason", "creator", "audit_id", "origin", "expires_at"))
REPUTATION_IMPORT_MAX_BYTES = 4 * 1024 * 1024
REPUTATION_IMPORT_MAX_EXPIRES_AT = 100_000_000_000
REPUTATION_BEARER_REQUIRED = "reputation administration requires a backchannel bearer token with nauthilus:admin"

# The form of the configuration key client_secret_digest: this prefix and the hexadecimal SHA-256 digest.
CLIENT_SECRET_DIGEST_PREFIX = "sha256:"
OIDC_CLIENTS_PATH = "/api/v1/identity/oidc/clients"
OIDC_CLIENT_SECRET_FIELD = "client_secret"
OIDC_CLIENT_PUBLIC_KEY_FIELD = "client_public_key"
OIDC_CLIENT_AUTH_METHOD_FIELD = "token_endpoint_auth_method"
OIDC_CLIENT_KEY_AUTH_METHOD = "private_key_jwt"
SAML_SERVICE_PROVIDERS_PATH = "/api/v1/identity/saml/service-providers"
SAML_SERVICE_PROVIDER_PATH = "/api/v1/identity/saml/service-provider"
SAML_SERVICE_PROVIDER_CERT_FIELD = "cert"
LISTS_PATH = "/api/v1/lists"
LIST_ELEMENTS_FIELD = "elements"
LIST_DESCRIPTION_FIELD = "description"
# add and remove read a list and replace it at the revision read; a write of another caller in between makes them
# read again, up to this number of times.
LIST_CHANGE_ATTEMPTS = 3
MANAGED_PAGE_SIZE = 500
MANAGED_HISTORY_SUFFIX = "/history"
MANAGED_ROLLBACK_SUFFIX = "/rollback"
MANAGED_IMPORT_INCOMPLETE = "import-incomplete"
# An import that runs out of time is repeated while it makes progress, up to this number of requests.
MANAGED_IMPORT_ATTEMPTS = 100
MANAGED_IMPORT_MAX_PAUSE = 10.0
PROBLEM_TYPE_PREFIX = "urn:nauthilus:problem:"
GENERATED_SECRET_NOTE = "note: the client secret is shown this once; the server keeps only its digest"
LINE_BREAK_NOTE = "note: the line break at the end of the input is not part of the secret and was left out"
SECRET_SHAPE_NOTE = ("note: the secret contains a line break or control character, starts with a byte order mark, "
                     "or has white space at its edge; a client that reads or trims its secret differently presents "
                     "another value")
UTF8_BYTE_ORDER_MARK = b"\xef\xbb\xbf"

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_INTERRUPTED = 130
EXIT_HISTORY_PARTIAL = 3
EXIT_HISTORY_UNAVAILABLE = 4
EXIT_QUERY_TOO_BROAD = 5
EXIT_CONFIG_RESTART_REQUIRED = 6
EXIT_CONFIG_REJECTED = 7
EXIT_CONFIG_APPLIED_WITH_ERRORS = 8
EXIT_IMPORT_INCOMPLETE = 9

CONFIG_PATH = "/api/v1/config/"
# A rejected candidate is a result the server reports in full, not a transport failure.
CONFIG_REPORT_STATUSES = (409, 422)
CONFIG_OUTCOME_EXIT_CODES = {
    "applied": EXIT_OK,
    "valid": EXIT_OK,
    "restart_required": EXIT_CONFIG_RESTART_REQUIRED,
    "rejected": EXIT_CONFIG_REJECTED,
    "applied_with_errors": EXIT_CONFIG_APPLIED_WITH_ERRORS,
}
CONFIG_EXIT_HELP = """exit codes:
  0  the candidate is valid (validate) or is the active configuration (reload)
  6  restart required: the candidate changes configuration bound to the process start; nothing was published
  7  rejected: the candidate is invalid; nothing was published
  8  applied with errors: the candidate is active, but a component failed to apply it
  1  any other error (HTTP 401/403/503, transport)
  2  command-line usage error

Each command acts on the instance that answers the request, not on a fleet."""

SUPPORT_PATH = "/api/v1/support/"
SUPPORT_SCHEMA_VERSION = "1"
SUPPORT_READ_SCOPE = "nauthilus:history_read"
SUPPORT_DETAIL_SCOPE = "nauthilus:history_detail"
SUPPORT_MAX_WINDOW = timedelta(days=31)
SUPPORT_MAX_PAGES = 20
SUPPORT_ATTEMPT_LIMIT = 50
SUPPORT_BAN_LIMIT = 20
SUPPORT_AUDIT_REFERENCE = re.compile(r"[A-Za-z0-9._:/-]{1,64}")
SUPPORT_ATTEMPT_ID = re.compile(r"fl1\.[0-9a-f]{32}|rq1\.[A-Za-z0-9_-]{1,64}")
SUPPORT_BAN_REF = re.compile(r"[0-9a-f]{32}")
SUPPORT_DURATION = re.compile(r"([1-9][0-9]{0,5})([smhd])")
SUPPORT_DURATION_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
RFC3339_TIMESTAMP = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})")
SUPPORT_ERROR_EXIT_CODES = {
    **dict.fromkeys(("INVALID_REQUEST", "WINDOW_TOO_LARGE", "INVALID_CURSOR", "INVALID_ATTEMPT_ID", "UNAUTHORIZED",
                     "FORBIDDEN", "INTERNAL_ERROR"), EXIT_FAILURE),
    **dict.fromkeys(("HISTORY_BUSY", "HISTORY_NOT_CONFIGURED", "HISTORY_SOURCE_UNAVAILABLE", "HISTORY_READER_UNSAFE",
                     "HISTORY_TIMEOUT"), EXIT_HISTORY_UNAVAILABLE),
    "QUERY_TOO_BROAD": EXIT_QUERY_TOO_BROAD,
}
SUPPORT_STATUS_EXIT_CODES = {422: EXIT_QUERY_TOO_BROAD, 429: EXIT_HISTORY_UNAVAILABLE, 503: EXIT_HISTORY_UNAVAILABLE}
SUPPORT_ERROR_HINTS = {
    EXIT_HISTORY_UNAVAILABLE: "the history store is unavailable or busy; retry later",
    EXIT_QUERY_TOO_BROAD: "the query is too broad; narrow the window (--since or --from/--until) or add filters",
}
# Both history scopes grant the same complete history access; the detail scope is kept for existing grants.
SUPPORT_HISTORY_SCOPES = (SUPPORT_READ_SCOPE, SUPPORT_DETAIL_SCOPE)
SUPPORT_SCOPE_HINT = f"the bearer token needs {SUPPORT_READ_SCOPE} (or the equivalent {SUPPORT_DETAIL_SCOPE})"
SUPPORT_EXIT_HELP = """exit codes:
  0  processed and history.availability is "available"
  3  processed, but history is partial (a stderr warning lists history.conditions)
  4  history unavailable or busy (HTTP 503 or 429)
  5  query too broad (HTTP 422); narrow the window or add filters
  1  any other error (local validation, HTTP 400/401/403/500, transport)
  2  command-line usage error

A historical login failure in the data is never a non-zero exit by itself.
An empty result does not prove that no login or ban happened."""


class ClientError(RuntimeError):
    """ClientError represents an operator-facing request or configuration failure."""

    def __init__(self, message: str, *, exit_code: int = EXIT_FAILURE) -> None:
        super().__init__(message)
        self.exit_code = exit_code


class HTTPClientError(ClientError):
    """Preserve an acknowledged HTTP status without changing existing error handling."""

    def __init__(self, message: str, status: int, response: "Response | None" = None) -> None:
        super().__init__(message)
        self.status = status
        self.response = response


@dataclass(frozen=True)
class Response:
    """Response stores the HTTP response after body decoding."""

    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    parsed: Any


@dataclass(frozen=True)
class CommandOutcome:
    """CommandOutcome lets a command choose its process exit code and stderr notes besides the rendered result; a
    command that renders its own compact text sets text instead of printing the response."""

    result: Any
    exit_code: int = EXIT_OK
    notes: tuple[str, ...] = ()
    text: str | None = None


@dataclass(frozen=True)
class ResolveOverride:
    """ResolveOverride pins a host and port to a concrete connect address."""

    host: str
    port: int
    address: str


@dataclass
class ClientConfig:
    """ClientConfig contains runtime API and authentication settings."""

    url: str
    token_url: str
    timeout: float
    scopes: str
    client_auth_method: str
    client_id: str | None = None
    client_secret: str | None = None
    bearer_token: str | None = None
    basic_user: str | None = None
    basic_password: str | None = None
    token_cache: Path | None = None
    insecure: bool = False
    resolve: tuple[ResolveOverride, ...] = ()


class ResolvedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that keeps TLS SNI while overriding the TCP address."""

    def __init__(
        self,
        host: str,
        port: int | None,
        *,
        timeout: float,
        context: ssl.SSLContext,
        connect_host: str | None = None,
        connect_port: int | None = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._connect_host = connect_host or host
        self._connect_port = connect_port or port or 443

    def connect(self) -> None:
        """Open the socket against the override while preserving original SNI."""

        sock = socket.create_connection((self._connect_host, self._connect_port), self.timeout, self.source_address)

        if self._tunnel_host:
            self.sock = sock
            self._tunnel()

        server_hostname = self.host if ssl.HAS_SNI else None
        self.sock = self._context.wrap_socket(sock, server_hostname=server_hostname)


class NauthilusClient:
    """NauthilusClient performs authenticated backchannel HTTP requests."""

    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        self._ssl_context = self._build_ssl_context(config.insecure)

    def get(self, path: str, query: dict[str, str] | None = None) -> Response:
        """Send a GET request."""

        return self.request("GET", path, query=query)

    def post(self, path: str, body: Any | None = None, query: dict[str, str] | None = None) -> Response:
        """Send a JSON POST request."""

        return self.request("POST", path, body=body, query=query)

    def delete(self, path: str, body: Any | None = None, query: dict[str, str] | None = None) -> Response:
        """Send a DELETE request with an optional JSON body."""

        return self.request("DELETE", path, body=body, query=query)

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        body: Any | None = None,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        authenticated: bool = True,
    ) -> Response:
        """Send an HTTP request and parse JSON responses when possible."""

        url = self._absolute_url(path_or_url, query)
        request_headers = dict(headers or {})
        data: bytes | None = None

        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")

        if authenticated:
            request_headers.update(self._authorization_headers())

        response = self._send(method.upper(), url, body=data, headers=request_headers)
        if response.status >= 400:
            raise HTTPClientError(format_http_error(method.upper(), url, response), response.status, response)

        return response

    def token_status(self) -> dict[str, Any]:
        """Return cached token metadata without exposing the token value."""

        cached = self._load_cached_token()
        if cached is None:
            return {"cached": False}

        expires_at = int(cached.get("expires_at", 0))

        return {
            "cached": True,
            "expires_at": expires_at,
            "expires_in": max(0, expires_at - int(time.time())),
            "client_id": cached.get("client_id"),
            "scope": cached.get("scope"),
            "token_url": cached.get("token_url"),
        }

    def clear_token_cache(self) -> dict[str, Any]:
        """Delete the local token cache if it exists."""

        if self.config.token_cache is None:
            return {"removed": False, "reason": "token cache disabled"}

        try:
            self.config.token_cache.unlink()
            return {"removed": True, "path": str(self.config.token_cache)}
        except FileNotFoundError:
            return {"removed": False, "path": str(self.config.token_cache)}

    def _authorization_headers(self) -> dict[str, str]:
        if self.config.bearer_token:
            return {"Authorization": f"Bearer {self.config.bearer_token}"}

        if self.config.basic_user and self.config.basic_password:
            raw = f"{self.config.basic_user}:{self.config.basic_password}".encode("utf-8")
            return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}

        return {"Authorization": "Bearer " + self._get_access_token()}

    def _get_access_token(self) -> str:
        cached = self._load_cached_token()
        if cached is not None:
            token = cached.get("access_token")
            expires_at = int(cached.get("expires_at", 0))
            if isinstance(token, str) and token and time.time() < expires_at - 20:
                return token

        return self._fetch_access_token()

    def _fetch_access_token(self) -> str:
        if not self.config.client_id or not self.config.client_secret:
            raise ClientError(
                "missing OIDC client credentials; set client_id/client_secret, bearer_token, or basic auth")

        form = {
            "grant_type": "client_credentials",
            "scope": self.config.scopes,
        }
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        method = self.config.client_auth_method

        if method == "basic":
            # RFC 6749 section 2.3.1: both values are form-encoded first, because the server form-decodes them.
            raw = ":".join(urllib.parse.quote_plus(value)
                           for value in (self.config.client_id, self.config.client_secret)).encode("ascii")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        elif method == "post":
            form["client_id"] = self.config.client_id
            form["client_secret"] = self.config.client_secret
        else:
            raise ClientError(f"unsupported client auth method: {method}")

        data = urllib.parse.urlencode(form).encode("utf-8")
        response = self._send("POST", self.config.token_url, body=data, headers=headers)
        if response.status >= 400:
            raise ClientError(format_http_error("POST", self.config.token_url, response))

        if not isinstance(response.parsed, dict):
            raise ClientError("token endpoint did not return a JSON object")

        token = response.parsed.get("access_token")
        if not isinstance(token, str) or not token:
            raise ClientError("token endpoint response has no access_token")

        expires_in = int(response.parsed.get("expires_in", 60))
        self._save_cached_token(
            {
                "access_token": token,
                "expires_at": int(time.time()) + max(1, expires_in),
                "client_id": self.config.client_id,
                "scope": self.config.scopes,
                "token_url": self.config.token_url,
            }
        )

        return token

    def _send(self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]) -> Response:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"}:
            raise ClientError(f"unsupported URL scheme: {parsed.scheme}")

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        connection = self._connection(parsed.hostname or "", port, parsed.scheme)

        try:
            connection.request(method, path, body=body, headers=headers)
            http_response = connection.getresponse()
            response_body = http_response.read()
        finally:
            connection.close()

        response_headers = {key.lower(): value for key, value in http_response.getheaders()}
        parsed_body = parse_response_body(response_headers, response_body)

        return Response(
            status=http_response.status,
            reason=http_response.reason,
            headers=response_headers,
            body=response_body,
            parsed=parsed_body,
        )

    def _connection(self, host: str, port: int, scheme: str) -> http.client.HTTPConnection:
        override = self._resolve_override(host, port)
        if scheme == "https":
            return ResolvedHTTPSConnection(
                host,
                port,
                timeout=self.config.timeout,
                context=self._ssl_context,
                connect_host=override.address if override else None,
                connect_port=override.port if override else None,
            )

        connect_host = override.address if override else host
        connect_port = override.port if override else port

        return http.client.HTTPConnection(connect_host, port=connect_port, timeout=self.config.timeout)

    def _resolve_override(self, host: str, port: int) -> ResolveOverride | None:
        for item in self.config.resolve:
            if item.host == host and item.port == port:
                return item

        return None

    def _absolute_url(self, path_or_url: str, query: dict[str, str] | None) -> str:
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            base = path_or_url
        else:
            base = self.config.url.rstrip("/") + "/" + path_or_url.lstrip("/")

        if not query:
            return base

        parsed = urllib.parse.urlsplit(base)
        current = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        current.update({key: value for key, value in query.items() if value is not None})
        new_query = urllib.parse.urlencode(current)

        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))

    def _load_cached_token(self) -> dict[str, Any] | None:
        path = self.config.token_cache
        if path is None:
            return None

        try:
            with path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError):
            return None

        if data.get("client_id") != self.config.client_id:
            return None

        if data.get("scope") != self.config.scopes:
            return None

        if data.get("token_url") != self.config.token_url:
            return None

        return data

    def _save_cached_token(self, data: dict[str, Any]) -> None:
        path = self.config.token_cache
        if path is None:
            return

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(path.suffix + ".tmp")
            with tmp.open("w", encoding="utf-8") as handle:
                json.dump(data, handle, separators=(",", ":"))
                handle.write("\n")
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            os.replace(tmp, path)
        except OSError:
            return

    @staticmethod
    def _build_ssl_context(insecure: bool) -> ssl.SSLContext:
        if insecure:
            return ssl._create_unverified_context()

        return ssl.create_default_context()


def parse_response_body(headers: dict[str, str], body: bytes) -> Any:
    """Decode JSON bodies and return text for non-JSON payloads."""

    if not body:
        return None

    content_type = headers.get("content-type", "")
    if "json" in content_type:
        try:
            return json.loads(body.decode("utf-8"))
        except json.JSONDecodeError:
            return body.decode("utf-8", errors="replace")

    return body.decode("utf-8", errors="replace")


def format_http_error(method: str, url: str, response: Response) -> str:
    """Format an HTTP error without leaking request credentials."""

    detail = response.parsed
    if isinstance(detail, (dict, list)):
        rendered = json.dumps(detail, ensure_ascii=False)
    elif detail is None:
        rendered = ""
    else:
        rendered = str(detail)

    return f"{method} {url} failed with HTTP {response.status} {response.reason}: {rendered}".rstrip()


def load_env_file(path: str | None) -> dict[str, str]:
    """Load KEY=VALUE settings from a small env-style file."""

    if not path:
        return {}

    values: dict[str, str] = {}
    env_path = Path(path)
    if not env_path.exists():
        raise ClientError(f"env file does not exist: {path}")

    for number, line in enumerate(env_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if "=" not in stripped:
            # The line may hold a secret, so only its number is reported.
            raise ClientError(f"invalid env file {path}: line {number} is not KEY=VALUE")

        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
            value = value[1:-1]
        values[key] = value

    return values


def first_value(name: str, args: argparse.Namespace, env_file: dict[str, str],
                default: str | None = None) -> str | None:
    """Resolve a setting from CLI, process environment, env file, then default."""

    attr = name.lower()
    cli_value = getattr(args, attr, None)
    if isinstance(cli_value, bool):
        if cli_value:
            return "1"
    elif cli_value not in (None, ""):
        return cli_value

    env_name = "NAUTHILUS_" + name
    env_value = os.environ.get(env_name)
    if env_value not in (None, ""):
        return env_value

    file_value = env_file.get(env_name)
    if file_value not in (None, ""):
        return file_value

    return default


def secret_setting(name: str, args: argparse.Namespace, env_file: dict[str, str]) -> str | None:
    """Resolve a secret from the first layer that names it: CLI, process environment, then env file.

    A layer names a secret with its value or with the file that holds it, and both count alike: a file named
    on the command line wins over a value in the environment, which an operator may have set for another
    instance.
    """

    env_name = "NAUTHILUS_" + name
    layers = (
        (getattr(args, name.lower(), None), getattr(args, name.lower() + "_file", None)),
        (os.environ.get(env_name), os.environ.get(env_name + "_FILE")),
        (env_file.get(env_name), env_file.get(env_name + "_FILE")),
    )

    for value, file_value in layers:
        if value or file_value:
            return read_optional_secret(value, file_value)

    return None


def read_optional_secret(value: str | None, file_value: str | None) -> str | None:
    """Read a secret from a direct value or file path."""

    if value:
        return value

    if file_value:
        return Path(file_value).read_text(encoding="utf-8").strip()

    return None


def parse_resolve(values: Iterable[str]) -> tuple[ResolveOverride, ...]:
    """Parse resolve overrides in host:port:address form."""

    result: list[ResolveOverride] = []
    for raw in values:
        if not raw:
            continue

        for item in raw.split(","):
            item = item.strip()
            if not item:
                continue

            parts = item.rsplit(":", 2)
            if len(parts) != 3:
                raise ClientError(f"invalid resolve override {item!r}; expected host:port:address")

            host, port, address = parts
            result.append(ResolveOverride(host=host, port=int(port), address=address))

    return tuple(result)


def default_token_cache() -> Path:
    """Return a user-private default token cache path."""

    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        return Path(runtime_dir) / "nauthilus-admin-token.json"

    return Path.home() / ".cache" / "nauthilus-admin" / "token.json"


def build_config(args: argparse.Namespace) -> ClientConfig:
    """Build a client configuration from CLI flags, environment, and env-file."""

    env_file = load_env_file(args.env_file or os.environ.get("NAUTHILUS_ENV_FILE"))
    url = first_value("URL", args, env_file, DEFAULT_URL) or DEFAULT_URL
    token_url = first_value("TOKEN_URL", args, env_file, url.rstrip("/") + "/oidc/token")
    client_secret = secret_setting("CLIENT_SECRET", args, env_file)
    bearer_token = secret_setting("BEARER_TOKEN", args, env_file)
    basic_password = secret_setting("BASIC_PASSWORD", args, env_file)

    cache_value = first_value("TOKEN_CACHE", args, env_file, str(default_token_cache()))
    token_cache = None if cache_value in ("", "none", "off", "false") else Path(cache_value or "")

    insecure_value = first_value("INSECURE", args, env_file, "0")
    # CLI values are repeatable; an explicit CLI list replaces environment defaults.
    resolve_values = list(args.resolve or [])
    if not resolve_values:
        env_resolve = first_value("RESOLVE", args, env_file)
        if env_resolve:
            resolve_values.append(env_resolve)

    return ClientConfig(
        url=url,
        token_url=token_url or url.rstrip("/") + "/oidc/token",
        timeout=float(first_value("TIMEOUT", args, env_file, str(DEFAULT_TIMEOUT)) or DEFAULT_TIMEOUT),
        scopes=first_value("SCOPES", args, env_file, DEFAULT_SCOPES) or DEFAULT_SCOPES,
        client_auth_method=(first_value("CLIENT_AUTH_METHOD", args, env_file, "basic") or "basic").lower(),
        client_id=first_value("CLIENT_ID", args, env_file),
        client_secret=client_secret,
        bearer_token=bearer_token,
        basic_user=first_value("BASIC_USER", args, env_file),
        basic_password=basic_password,
        token_cache=token_cache,
        insecure=insecure_value.lower() in {"1", "true", "yes", "on"},
        resolve=parse_resolve(resolve_values),
    )


def print_response(response: Response, args: argparse.Namespace) -> None:
    """Render a response according to the requested output mode."""

    if args.output == "headers":
        print(json.dumps({"status": response.status, "headers": response.headers}, indent=2, sort_keys=True))
        return

    if args.output == "body":
        sys.stdout.buffer.write(response.body)
        if response.body and not response.body.endswith(b"\n"):
            sys.stdout.write("\n")
        return

    payload = response.parsed
    if payload is None:
        payload = {"status": response.status, "reason": response.reason}

    if args.output == "json":
        print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
        return

    if isinstance(payload, (dict, list)):
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(str(payload))


def print_object(payload: Any, args: argparse.Namespace) -> None:
    """Render a local object using the same output settings as API responses."""

    if args.output == "json":
        print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    else:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys so that no entry is silently shadowed."""

    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_json_argument(raw: str | None, file_path: str | None) -> Any:
    """Read a JSON argument from a string or file. A key that is named twice is refused: the parser would keep
    the last one, and what is sent would not be what the text says to every other reader."""

    if raw and file_path:
        raise ClientError("use either --data or --data-file, not both")

    if file_path:
        text = sys.stdin.read() if file_path == "-" else Path(file_path).read_text(encoding="utf-8")
        return json.loads(text, object_pairs_hook=reject_duplicate_keys)

    if raw:
        return json.loads(raw, object_pairs_hook=reject_duplicate_keys)

    return None


def parse_key_values(items: list[str] | None) -> dict[str, str]:
    """Parse repeated key=value CLI arguments."""

    result: dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise ClientError(f"expected key=value, got {item!r}")

        key, value = item.split("=", 1)
        result[key] = value

    return result


def cache_flush_body(args: argparse.Namespace, user: str) -> dict[str, str]:
    """Build the cache flush body of one user with the optional tenant restriction."""

    body = {"user": user}
    tenant = getattr(args, "tenant", None)
    if tenant:
        body["tenant"] = tenant

    return body


def cache_flush(client: NauthilusClient, args: argparse.Namespace) -> Any:
    """Flush cache state for one user."""

    path = "/api/v1/cache/flush/async" if args.async_mode else "/api/v1/cache/flush"
    response = client.delete(path, cache_flush_body(args, args.user))
    if args.wait:
        return wait_for_result(client, extract_job_id(response), args)

    return response


def cache_flush_file(client: NauthilusClient, args: argparse.Namespace) -> dict[str, Any]:
    """Flush cache state for every user listed in a file or stdin."""

    users = read_lines(args.file)
    if args.async_mode:
        return cache_flush_file_async(client, args, users)

    return cache_flush_file_sync(client, args, users)


def cache_flush_file_sync(client: NauthilusClient, args: argparse.Namespace, users: list[str]) -> dict[str, Any]:
    """Flush cache state synchronously for every user in the list."""

    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for user in users:
        try:
            response = client.delete("/api/v1/cache/flush", cache_flush_body(args, user))
            payload = response.parsed
            if args.summary_only:
                summary = summarize_flush_payload(payload)
                results.append({"user": user, "summary": summary})
                emit_live(args,
                          f"done user={user} status={summary.get('status')} removed={summary.get('removed_key_count')}")
            else:
                results.append({"user": user, "response": payload})
                emit_live(args, f"done user={user}")
        except Exception as exc:  # noqa: BLE001 - command should aggregate optional per-user failures.
            errors.append({"user": user, "error": str(exc)})
            emit_live(args, f"error user={user} msg={exc}")
            if not args.continue_on_error:
                break

    return {"requested": len(users), "succeeded": len(results), "failed": len(errors), "results": results,
            "errors": errors}


def cache_flush_file_async(client: NauthilusClient, args: argparse.Namespace, users: list[str]) -> dict[str, Any]:
    """Enqueue cache flush jobs for every user and optionally poll them together."""

    jobs: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for user in users:
        try:
            response = client.delete("/api/v1/cache/flush/async", cache_flush_body(args, user))
            job_id = extract_job_id(response)
            jobs.append({"user": user, "jobId": job_id, "status": "QUEUED"})
            emit_live(args, f"queued user={user} job={job_id}")
        except Exception as exc:  # noqa: BLE001 - command should aggregate optional per-user failures.
            errors.append({"user": user, "error": str(exc)})
            emit_live(args, f"error user={user} msg={exc}")
            if not args.continue_on_error:
                break

    if args.wait and jobs:
        poll_async_jobs(client, args, jobs)

    status_counts: dict[str, int] = {}
    for job in jobs:
        status = str(job.get("status", "UNKNOWN"))
        status_counts[status] = status_counts.get(status, 0) + 1

    return {
        "requested": len(users),
        "queued": len(jobs),
        "failed": len(errors),
        "status_counts": status_counts,
        "jobs": jobs,
        "errors": errors,
    }


def poll_async_jobs(client: NauthilusClient, args: argparse.Namespace, jobs: list[dict[str, Any]]) -> None:
    """Poll a batch of async jobs and update their status in place."""

    pending = {str(job["jobId"]): job for job in jobs}
    last_status = {str(job["jobId"]): str(job.get("status", "")) for job in jobs}
    deadline = time.time() + args.wait_timeout

    while pending and time.time() < deadline:
        for job_id, job in list(pending.items()):
            if time.time() >= deadline:
                break

            response = client.get(f"/api/v1/async/jobs/{urllib.parse.quote(job_id, safe='')}")
            payload = response.parsed if isinstance(response.parsed, dict) else {}
            result = payload.get("result") if isinstance(payload, dict) else {}
            if not isinstance(result, dict):
                continue

            status = str(result.get("status", "UNKNOWN"))
            job["status"] = status
            job["resultCount"] = result.get("resultCount")
            if result.get("error"):
                job["error"] = result.get("error")

            if status != last_status.get(job_id):
                emit_live(
                    args,
                    f"{status.lower()} user={job.get('user')} job={job_id} result_count={job.get('resultCount')}",
                )
                last_status[job_id] = status

            if status in {"DONE", "ERROR"}:
                pending.pop(job_id, None)

        if pending:
            emit_live(args, format_pending_summary(jobs, len(pending)))
            time.sleep(args.wait_interval)

    for job in pending.values():
        if getattr(args, "pending_ok", False):
            if job.get("status") in {"QUEUED", "INPROGRESS"}:
                job["status"] = "PENDING"
            emit_live(args, f"pending user={job.get('user')} job={job.get('jobId')}")
        else:
            job["status"] = "TIMEOUT"
            emit_live(args, f"timeout user={job.get('user')} job={job.get('jobId')}")


def emit_live(args: argparse.Namespace, message: str) -> None:
    """Emit live progress messages to stderr when requested."""

    if getattr(args, "live", False):
        print(message, file=sys.stderr, flush=True)


def format_pending_summary(jobs: list[dict[str, Any]], pending_count: int) -> str:
    """Format a compact live summary for a polled async batch."""

    counts: dict[str, int] = {}
    for job in jobs:
        status = str(job.get("status", "UNKNOWN"))
        counts[status] = counts.get(status, 0) + 1

    parts = [f"{status.lower()}={count}" for status, count in sorted(counts.items())]
    return f"pending_summary pending={pending_count} " + " ".join(parts)


def summarize_flush_payload(payload: Any) -> dict[str, Any]:
    """Summarize a cache flush response without carrying every removed key."""

    if not isinstance(payload, dict):
        return {"status": "unknown"}

    result = payload.get("result")
    if not isinstance(result, dict):
        return {"status": "unknown"}

    removed_keys = result.get("removed_keys")
    removed_count = len(removed_keys) if isinstance(removed_keys, list) else None

    return {
        "status": result.get("status"),
        "removed_key_count": removed_count,
    }


def read_lines(path: str) -> list[str]:
    """Read non-empty, non-comment lines from a path or stdin."""

    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def bruteforce_list(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """List brute-force state with optional filters."""

    query: dict[str, str] = {}
    if args.limit is not None:
        query["limit"] = str(args.limit)
    if args.offset is not None:
        query["offset"] = str(args.offset)

    body: dict[str, Any] = {}
    if args.account:
        body["accounts"] = args.account
    if args.ip:
        body["ip_addresses"] = args.ip
    if args.tenant:
        body["tenant"] = args.tenant

    if args.via_mapping:
        if not args.account:
            raise ValueError("--via-mapping requires at least one --account")
        body["account_resolution"] = ACCOUNT_RESOLUTION_MAPPING
        return bruteforce_list_via_mapping(client, args, body, query)

    if body:
        return client.post("/api/v1/bruteforce/list", body, query=query)

    return client.get("/api/v1/bruteforce/list", query=query)


def bruteforce_list_via_mapping(client: NauthilusClient, args: argparse.Namespace, body: dict[str, Any],
                                query: dict[str, str]) -> Response:
    """List brute-force state with account-mapping resolution and never report an undecided all-clear."""

    try:
        response = client.post("/api/v1/bruteforce/list", body, query=query)
    except HTTPClientError as exc:
        section = account_section(exc.response.parsed if exc.response else None)
        if exc.status == 400 and "account_resolution" not in str(exc):
            # A current server names the field in its own validation errors; an older server with
            # OpenAPI request validation only reports a generic contract failure for the unknown field.
            raise ClientError(f"{exc}\nhint: if this is an older server, it rejects account_resolution; "
                              "retry without --via-mapping to check the literal names only") from exc
        if not section or "resolutions" not in section:
            raise
        print_response(exc.response, args)
        report_account_resolutions(section)
        raise ClientError(f"brute-force listing is incomplete (HTTP {exc.status}); "
                          "names marked undecided were not checked reliably") from exc

    section = account_section(response.parsed)
    if not section or section.get("account_resolution") != ACCOUNT_RESOLUTION_MAPPING:
        print_response(response, args)
        raise ClientError("server ignored account_resolution (older server?); "
                          "only the literal names were checked, no alias was resolved")

    report_account_resolutions(section)
    problem = undecided_account_resolutions(section, args.account)
    if problem:
        print_response(response, args)
        raise ClientError(problem)
    return response


def undecided_account_resolutions(section: dict[str, Any], requested: list[str]) -> str | None:
    """Return why a successful listing still leaves requested names undecided, if it does."""

    resolutions = [item for item in section.get("resolutions") or [] if isinstance(item, dict)]
    undecided = [str(item.get("input", "")) for item in resolutions if item.get("status") == "error"]
    reported = {item.get("input") for item in resolutions}
    missing = [name for name in dict.fromkeys(requested) if name and name not in reported]

    if undecided:
        return "undecided names despite a successful response: " + ", ".join(undecided)
    if missing:
        return "server reported no resolution for: " + ", ".join(missing)
    return None


def account_section(payload: Any) -> dict[str, Any] | None:
    """Return the blocked-account section of a brute-force list payload."""

    result = payload.get("result") if isinstance(payload, dict) else None
    if isinstance(result, list) and len(result) == 2 and isinstance(result[1], dict):
        return result[1]
    return None


def describe_account_resolution(resolution: dict[str, Any]) -> str:
    """Render one per-name resolution, leading with whether state was found."""

    name = resolution.get("input", "")
    status = resolution.get("status", "")
    matched = resolution.get("matched") or []
    accounts = resolution.get("accounts") or []
    found = f"state found for {', '.join(matched)}" if matched else "no brute-force state found"

    if status == "error":
        return f"{name}: UNDECIDED, account mapping could not be read: {resolution.get('error', 'unknown error')}"
    if status == "ambiguous":
        return f"{name}: {found}; AMBIGUOUS mapping to {', '.join(accounts)} (all checked; verify the owner)"
    if status == "mapped" and accounts:
        return f"{name}: {found}; stored mapping -> {accounts[0]} (not re-verified against the backend)"
    return (f"{name}: {found}; no stored mapping, only the literal name was checked "
            "(a never-used alias or different spelling may belong to an account listed under its canonical name)")


def report_account_resolutions(section: dict[str, Any]) -> None:
    """Print per-name resolution results to stderr so stdout stays machine-readable."""

    for resolution in section.get("resolutions") or []:
        print(describe_account_resolution(resolution), file=sys.stderr)


def bruteforce_flush(client: NauthilusClient, args: argparse.Namespace) -> Any:
    """Flush brute-force state for one rule and IP address."""

    body = {"ip_address": args.ip, "rule_name": args.rule}
    if args.protocol:
        body["protocol"] = args.protocol
    if args.oidc_cid:
        body["oidc_cid"] = args.oidc_cid

    path = "/api/v1/bruteforce/flush/async" if args.async_mode else "/api/v1/bruteforce/flush"
    response = client.delete(path, body)
    if args.wait:
        return wait_for_result(client, extract_job_id(response), args)

    return response


def extract_job_id(response: Response) -> str:
    """Extract a job ID from an async response envelope."""

    if not isinstance(response.parsed, dict):
        raise ClientError("async response was not a JSON object")

    result = response.parsed.get("result")
    if not isinstance(result, dict) or not result.get("jobId"):
        raise ClientError("async response did not contain result.jobId")

    return str(result["jobId"])


def wait_for_result(client: NauthilusClient, job_id: str, args: argparse.Namespace) -> Response:
    """Poll an async job until it reaches a terminal state."""

    deadline = time.time() + args.wait_timeout
    last_response: Response | None = None
    while time.time() < deadline:
        last_response = client.get(f"/api/v1/async/jobs/{urllib.parse.quote(job_id, safe='')}")
        status = ""
        if isinstance(last_response.parsed, dict):
            result = last_response.parsed.get("result")
            if isinstance(result, dict):
                status = str(result.get("status", ""))
        if status in {"DONE", "ERROR"}:
            return last_response
        time.sleep(args.wait_interval)

    raise ClientError(f"async job {job_id} did not finish within {args.wait_timeout:.1f}s")


def auth_json(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Call the JSON authentication endpoint for operational tests."""

    query: dict[str, str] = {}
    if args.mode:
        query["mode"] = args.mode
    if args.no_cache:
        query["cache"] = "0"
    if args.no_memory:
        query["in-memory"] = "0"

    body: dict[str, Any] = {}
    if args.user:
        body["username"] = args.user
    if args.password or args.password_file or args.ask_pass:
        body["password"] = read_password(args)
    if args.client_ip:
        body["client_ip"] = args.client_ip
    if args.client_port:
        body["client_port"] = args.client_port
    if args.protocol:
        body["protocol"] = args.protocol
    if args.method:
        body["method"] = args.method
    if args.auth_login_attempt is not None:
        body["auth_login_attempt"] = args.auth_login_attempt

    return client.post("/api/v1/auth/json", body, query=query)


def read_password(args: argparse.Namespace) -> str:
    """Read an authentication password from one of the supported sources."""

    sources = [bool(args.password), bool(args.password_file), bool(args.ask_pass)]
    if sum(sources) > 1:
        raise ClientError("use only one of --password, --password-file, or --ask-pass")

    if args.password_file:
        return Path(args.password_file).read_text(encoding="utf-8").rstrip("\n")

    if args.ask_pass:
        return getpass.getpass("Password: ")

    return args.password or ""


def prompt_new_secret() -> bytes:
    """Ask for a secret twice without echo, so that a typing mistake does not end up in a configuration.

    Without a terminal on standard input the operator most likely meant to pipe the secret, and without any
    terminal the prompt would read standard input and may echo it.
    """

    if not sys.stdin.isatty():
        raise ClientError("no terminal to ask for the secret; pass --secret-file FILE, or --secret-file - for "
                          "standard input")

    try:
        secret = getpass.getpass("Client secret: ")
        repeated = getpass.getpass("Repeat client secret: ") if secret else secret
    except EOFError:
        raise ClientError("no secret entered") from None

    if repeated != secret:
        raise ClientError("the two entries do not match")

    return secret.encode("utf-8")


def read_new_secret(source: str | None) -> tuple[bytes, tuple[str, ...]]:
    """Read a secret an operator supplies from a prompt, a file, or standard input ("-"), with notes for stderr.

    A secret is never taken from an argument, which would leave it in the shell history and the process list.
    The bytes of a file are used as they are, except for one line break at the end, which editors and echo add.
    """

    if source is None:
        return prompt_new_secret(), ()

    data = read_secret_source(source)
    for ending in (b"\r\n", b"\n"):
        if data.endswith(ending):
            return data[:-len(ending)], (LINE_BREAK_NOTE,)

    return data, ()


def read_secret_source(source: str) -> bytes:
    """Read the bytes of a file, or of standard input ("-"); a terminal is refused in both cases, because it
    shows what is typed."""

    name, handle = ("standard input", sys.stdin.buffer) if source == "-" else (source, open(source, "rb"))
    try:
        if sys.stdin.isatty() if source == "-" else handle.isatty():
            raise ClientError(f"{name} is a terminal, which would show the secret; leave out --secret-file to be "
                              "asked without echo")

        return handle.read()
    finally:
        if source != "-":
            handle.close()


def has_edge_whitespace(secret: bytes) -> bool:
    """Report white space at either end, as Unicode defines it where the bytes are text."""

    try:
        text = secret.decode("utf-8")
    except UnicodeDecodeError:
        return secret != secret.strip()

    return text != text.strip()


def secret_shape_notes(secret: bytes) -> tuple[str, ...]:
    """Warn about bytes a client is likely to drop or change, after which it presents another secret.

    The server compares the bytes it receives, so a digest of such a secret matches only a client that sends them
    unchanged. A secret of printable ASCII without a space at its edge is never reported.
    """

    suspicious = (has_edge_whitespace(secret) or secret.startswith(UTF8_BYTE_ORDER_MARK)
                  or any(byte < 0x20 or byte == 0x7F for byte in secret))

    return (SECRET_SHAPE_NOTE,) if suspicious else ()


def oidc_client_secret_digest(_client: NauthilusClient | None, args: argparse.Namespace) -> CommandOutcome:
    """Print the digest of a client secret as the value of client_secret_digest; nothing is sent to a server."""

    secret, notes = read_new_secret(args.secret_file)
    if not secret:
        raise ClientError("the secret is empty; an empty secret has no digest")

    return CommandOutcome(None, notes=(*notes, *secret_shape_notes(secret)),
                          text=CLIENT_SECRET_DIGEST_PREFIX + hashlib.sha256(secret).hexdigest())


def managed_query(args: argparse.Namespace, **fields: str | None) -> dict[str, str] | None:
    """Build the query of a request on managed resources from the tenant, the dry-run switch and the given
    fields."""

    query = dict(tenant_query(args) or {})
    if getattr(args, "dry_run", False):
        query["dry_run"] = "true"

    query.update(compact(fields))

    return query or None


def managed_problem(exc: HTTPClientError) -> ClientError:
    """Turn a problem answer of a managed resource API into one message with the fields it names; any other
    answer keeps the generic message."""

    problem = exc.response.parsed if exc.response is not None else None
    if not isinstance(problem, dict) or not str(problem.get("type", "")).startswith(PROBLEM_TYPE_PREFIX):
        return exc

    name = str(problem["type"])[len(PROBLEM_TYPE_PREFIX):]
    lines = [f"{problem.get('title') or name} (HTTP {exc.status}, {name})"]
    if problem.get("detail"):
        lines[0] += f": {problem['detail']}"

    if problem.get("free_at"):
        lines.append(f"  the identifier is free at {problem['free_at']}")

    lines.extend(f"  {entry.get('field')}: {entry.get('detail')}" for entry in list_field(problem, "errors")
                 if isinstance(entry, dict))

    return ClientError("\n".join(lines))


def refuse_oidc_client_secret_argument(args: argparse.Namespace, settings: dict[str, Any]) -> None:
    """Refuse a secret in --data, which is an argument and would leave it in the shell history and the process
    list, and put the key of --public-key-file into the settings."""

    # The server matches a field name without regard to case, so every spelling of the secret field counts.
    if args.data and any(str(key).casefold() == OIDC_CLIENT_SECRET_FIELD for key in settings):
        raise ClientError(f"{OIDC_CLIENT_SECRET_FIELD} is not accepted in --data; use --secret-file or --ask-secret")

    add_oidc_client_public_key(args, settings)


def add_oidc_client_public_key(args: argparse.Namespace, settings: dict[str, Any]) -> None:
    """Put the PEM text of --public-key-file into the settings, so that a key need not be written as a JSON
    string. It takes the place of a key the settings name: the output of show with a new key file changes the
    key of a client. Settings that name no authentication method then mean a client that signs in with that key."""

    key_file = getattr(args, "public_key_file", None)
    if not key_file:
        return

    settings[OIDC_CLIENT_PUBLIC_KEY_FIELD] = Path(key_file).read_text(encoding="utf-8")
    settings.setdefault(OIDC_CLIENT_AUTH_METHOD_FIELD, OIDC_CLIENT_KEY_AUTH_METHOD)


def add_saml_service_provider_cert(args: argparse.Namespace, settings: dict[str, Any]) -> None:
    """Put the PEM text of --cert-file into the settings, so that a certificate need not be written as a JSON
    string. It takes the place of a certificate the settings name."""

    cert_file = getattr(args, "cert_file", None)
    if cert_file:
        settings[SAML_SERVICE_PROVIDER_CERT_FIELD] = Path(cert_file).read_text(encoding="utf-8")


@dataclass(frozen=True)
class ManagedKind:
    """ManagedKind describes one kind of managed resource of the management API: its paths, the words that name
    it, the place of its list in a document, and what its settings take from the command line. A kind with a path
    of one resource names that resource in the query instead of a path segment."""

    collection: str
    item: str
    items: str
    list_field: str
    id_field: str
    id_arg: str
    document: tuple[str, ...]
    prepare_settings: Callable[[argparse.Namespace, dict[str, Any]], None]
    one: str | None = None
    secrets: bool = False
    # file_owned says that the configuration file holds resources of the kind as well, tenants that a resource
    # belongs to a tenant, and options that the settings may come from options alone, without --data.
    file_owned: bool = True
    tenants: bool = True
    options: bool = False

    def path(self, name: str | None = None, suffix: str = "") -> str:
        """Return the path of the collection, of one resource, or of a sub-resource of one resource."""

        if name is None:
            return self.collection

        if self.one is not None:
            return self.one + suffix

        return f"{self.collection}/{urllib.parse.quote(name, safe='')}{suffix}"

    def query_of(self, name: str | None) -> dict[str, str]:
        """Return the query that names one resource, which only a kind with a path of one resource has."""

        return {self.id_field: name} if self.one is not None and name is not None else {}

    def named(self, args: argparse.Namespace) -> str | None:
        """Return the resource the command line names."""

        return getattr(args, self.id_arg, None)

    @property
    def place(self) -> str:
        """Return the place of the list of a document, such as identity.oidc.clients."""

        return ".".join(self.document)


OIDC_CLIENTS = ManagedKind(OIDC_CLIENTS_PATH, "client", "clients", "clients", "client_id", "managed_client_id",
                           ("identity", "oidc", "clients"), refuse_oidc_client_secret_argument, secrets=True)
SAML_SERVICE_PROVIDERS = ManagedKind(SAML_SERVICE_PROVIDERS_PATH, "service provider", "service providers",
                                     "service_providers", "entity_id", "entity_id",
                                     ("identity", "saml", "service_providers"), add_saml_service_provider_cert,
                                     one=SAML_SERVICE_PROVIDER_PATH)



def add_list_settings(args: argparse.Namespace, settings: dict[str, Any]) -> None:
    """Put what the options of a list name into its settings: the type, the description, and the elements of
    --elements-file, which take the place of elements the settings name. A new list without elements is empty;
    a replace must name them, so that a forgotten option never empties a list."""

    for option, field in (("type", "type"), ("description", LIST_DESCRIPTION_FIELD)):
        if getattr(args, option, None) is not None:
            settings[field] = getattr(args, option)

    if getattr(args, "elements_file", None):
        settings[LIST_ELEMENTS_FIELD] = read_lines(args.elements_file)

    if LIST_ELEMENTS_FIELD not in settings:
        if not getattr(args, "list_new", False):
            raise ClientError("the list settings must name its elements; pass --elements-file, --data or --data-file")

        settings[LIST_ELEMENTS_FIELD] = []


LISTS = ManagedKind(LISTS_PATH, "list", "lists", "lists", "name", "list_name", ("lists",), add_list_settings,
                    file_owned=False, tenants=False, options=True)


def list_element_key(kind: str | None, element: str) -> str:
    """Return the form in which the server compares an element of a list of a type, so that add skips an element
    the list holds in another spelling and remove finds it: a domain in lower case without a final dot, an address
    or a network in its canonical form. An element that does not parse stays as it is; the server judges it."""

    if kind == "domains":
        return element.lower().removesuffix(".")

    if kind != "networks":
        return element

    # The server refuses an address with a zone and a netmask in place of a prefix length, so such an element
    # matches nothing and is left to the server.
    address_part, _, length = element.partition("/")
    if "%" in address_part or (length and not length.isdigit()):
        return element

    try:
        if "/" not in element:
            address = ipaddress.ip_address(element)
            mapped = getattr(address, "ipv4_mapped", None)
            return str(mapped or address)

        network = ipaddress.ip_network(element, strict=False)
    except ValueError:
        return element

    # A mapped network stands for the IPv4 network it maps, as on the server; masking leaves the mapped form only
    # for a prefix of at least 96 bits.
    mapped = getattr(network.network_address, "ipv4_mapped", None)
    if mapped is not None:
        return f"{mapped}/{network.prefixlen - 96}"

    return str(network)


def changed_list_elements(stored: list[str], kind: str | None, given: list[str], adding: bool) -> tuple[list[str], list[str]]:
    """Return the elements of a list after adding or removing the given ones, and the given elements that
    changed nothing: those the list holds already, or does not hold."""

    keys = {list_element_key(kind, element) for element in stored}
    unchanged: list[str] = []

    if adding:
        elements = list(stored)
        for element in given:
            key = list_element_key(kind, element)
            if key in keys:
                unchanged.append(element)
                continue

            keys.add(key)
            elements.append(element)

        return elements, unchanged

    removed = {list_element_key(kind, element) for element in given}
    unchanged = [element for element in given if list_element_key(kind, element) not in keys]

    return [element for element in stored if list_element_key(kind, element) not in removed], unchanged


def read_list_elements(args: argparse.Namespace) -> list[str]:
    """Read the elements add or remove names: the arguments, then the lines of --elements-file."""

    given = list(args.elements)
    if args.elements_file:
        given.extend(read_lines(args.elements_file))

    if not given:
        raise ClientError("name at least one element, as an argument or in --elements-file")

    return given


def lists_change(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Add elements to a list or remove them: read the list, change its elements, and replace it at the revision
    read. A write of another caller in between makes the command read again, unless --revision binds it."""

    adding = args.list_change == "add"
    given = read_list_elements(args)

    for attempt in range(1, LIST_CHANGE_ATTEMPTS + 1):
        try:
            # The read carries no dry run: a dry run changes nothing, but it is held against the list as it is.
            current = client.request("GET", LISTS.path(args.list_name))
        except HTTPClientError as exc:
            raise managed_problem(exc) from None

        stored = current.parsed if isinstance(current.parsed, dict) else {}
        tag = f'"{args.revision}"' if args.revision is not None else current.headers.get("etag")

        elements, unchanged = changed_list_elements(list_field(stored, LIST_ELEMENTS_FIELD), stored.get("type"), given, adding)
        notes = tuple(f"note: {element} is {'already' if adding else 'not'} an element of {args.list_name}"
                      for element in unchanged)

        if len(unchanged) == len(given):
            return CommandOutcome(current, notes=notes)

        # A replace takes the description it is sent, so the one the list holds goes along.
        body: dict[str, Any] = {LIST_ELEMENTS_FIELD: elements}
        if stored.get(LIST_DESCRIPTION_FIELD):
            body[LIST_DESCRIPTION_FIELD] = stored[LIST_DESCRIPTION_FIELD]

        try:
            response = client.request("PUT", LISTS.path(args.list_name), body=body,
                                      headers={"If-Match": tag} if tag else None, query=managed_query(args))
        except HTTPClientError as exc:
            problem = exc.response.parsed if exc.response is not None else None
            mismatch = isinstance(problem, dict) and problem.get("type") == PROBLEM_TYPE_PREFIX + "revision-mismatch"
            if mismatch and args.revision is None and attempt < LIST_CHANGE_ATTEMPTS:
                continue

            raise managed_problem(exc) from None

        return CommandOutcome(response, notes=notes)

    raise ClientError(f"the list {args.list_name} kept changing; run the command again")


def send_managed(client: NauthilusClient, method: str, args: argparse.Namespace, *, name: str | None = None,
                 suffix: str = "", body: Any | None = None, revision: str | None = None,
                 **fields: str | None) -> Response:
    """Send one request on the managed resources of the kind of the command; a revision becomes the If-Match
    header of a conditional write."""

    kind: ManagedKind = args.managed_kind
    headers = {"If-Match": revision} if revision else None

    try:
        return client.request(method, kind.path(name, suffix), body=body, headers=headers,
                              query=managed_query(args, **kind.query_of(name), **fields))
    except HTTPClientError as exc:
        raise managed_problem(exc) from None


def managed_revision(client: NauthilusClient, args: argparse.Namespace) -> str:
    """Return the If-Match value of a conditional write: the revision named on the command line, or the entity
    tag the server holds for the resource now."""

    if args.revision is not None:
        return f'"{args.revision}"'

    kind: ManagedKind = args.managed_kind
    name = kind.named(args)

    try:
        current = client.request("GET", kind.path(name), query={**(tenant_query(args) or {}), **kind.query_of(name)})
    except HTTPClientError as exc:
        raise managed_problem(exc) from None

    tag = current.headers.get("etag")
    if not tag:
        raise ClientError(f"{kind.item} {name} is not a managed {kind.item}; only managed {kind.items} can be changed "
                          "through the API")

    return tag


def read_managed_settings(args: argparse.Namespace) -> dict[str, Any]:
    """Read the settings of a resource as a JSON object from --data or --data-file, with what the kind takes
    from further options."""

    kind: ManagedKind = args.managed_kind

    # Checked before either is read, so that no input is consumed for a command that fails.
    if getattr(args, "elements_file", None) == "-" and getattr(args, "data_file", None) == "-":
        raise ClientError("standard input cannot carry both the settings and the elements")

    settings = read_json_argument(args.data, args.data_file)
    if settings is None and kind.options:
        settings = {}

    if not isinstance(settings, dict):
        raise ClientError(f"the {kind.item} settings must be a JSON object; pass --data or --data-file")

    kind.prepare_settings(args, settings)

    return settings


def read_oidc_client_secret(args: argparse.Namespace) -> tuple[str | None, tuple[str, ...]]:
    """Read the secret an operator supplies for a client, or none when the server is to generate one."""

    if not (args.ask_secret or args.secret_file):
        return None, ()

    if args.ask_secret and args.secret_file:
        raise ClientError("use either --ask-secret or --secret-file, not both")

    if args.secret_file == "-" and getattr(args, "data_file", None) == "-":
        raise ClientError("standard input cannot carry both the settings and the secret")

    secret, notes = read_new_secret(None if args.ask_secret else args.secret_file)
    if not secret:
        raise ClientError("the secret is empty")

    try:
        return secret.decode("utf-8"), (*notes, *secret_shape_notes(secret))
    except UnicodeDecodeError:
        raise ClientError("the secret is not valid UTF-8 text") from None


def managed_outcome(response: Response, notes: tuple[str, ...] = ()) -> CommandOutcome:
    """Add the note that a generated secret is shown once to the answer of a write that carries one."""

    payload = response.parsed
    if isinstance(payload, dict) and payload.get(OIDC_CLIENT_SECRET_FIELD):
        notes = (*notes, GENERATED_SECRET_NOTE)

    return CommandOutcome(response, notes=notes)


def managed_list(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """List the resources of both owners, following the pages of the server to the end."""

    kind: ManagedKind = args.managed_kind
    listed: list[Any] = []
    after: str | None = None

    while True:
        response = send_managed(client, "GET", args, source=getattr(args, "source", None), after=after,
                                limit=str(MANAGED_PAGE_SIZE))
        listed.extend(list_field(response.parsed, kind.list_field))

        after = response.parsed.get("next") if isinstance(response.parsed, dict) else None
        if not after:
            return CommandOutcome({kind.list_field: listed})


def managed_show(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Show one resource; one of the configuration file is shown with its name and owner only."""

    return send_managed(client, "GET", args, name=args.managed_kind.named(args))


def managed_create(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Create a managed resource. A client without a supplied secret gets one the server generates where it
    needs one."""

    kind: ManagedKind = args.managed_kind
    settings = read_managed_settings(args)
    secret, notes = read_oidc_client_secret(args) if kind.secrets else (None, ())

    if kind.named(args):
        settings[kind.id_field] = kind.named(args)

    if secret is not None:
        settings[OIDC_CLIENT_SECRET_FIELD] = secret

    return managed_outcome(send_managed(client, "POST", args, body=settings), notes)


def managed_replace(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Replace the settings of a managed resource at the revision named or read; a client keeps its secret."""

    return send_managed(client, "PUT", args, name=args.managed_kind.named(args), body=read_managed_settings(args),
                        revision=managed_revision(client, args))


def managed_delete(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Delete a managed resource at the revision named or read."""

    return send_managed(client, "DELETE", args, name=args.managed_kind.named(args), revision=managed_revision(client, args))


def oidc_clients_secret_rotate(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Let the server generate a new secret for a client that signs in with one; it is shown once."""

    return managed_outcome(send_managed(client, "POST", args, name=args.managed_client_id, suffix="/secret"))


def oidc_clients_secret_set(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Give a client the secret the operator supplies from a prompt, a file or standard input."""

    args.ask_secret = args.secret_file is None
    secret, notes = read_oidc_client_secret(args)

    return managed_outcome(send_managed(client, "POST", args, name=args.managed_client_id, suffix="/secret",
                                        body={OIDC_CLIENT_SECRET_FIELD: secret}), notes)


def managed_history(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Show the versions the store keeps of a managed resource, oldest first. No version carries a secret."""

    return send_managed(client, "GET", args, name=args.managed_kind.named(args), suffix=MANAGED_HISTORY_SUFFIX)


def managed_rollback(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Restore the settings of the version --to names, at the revision named or read. A client keeps its secret;
    a version that needs one while the client holds none brings a generated secret, shown once."""

    return managed_outcome(send_managed(client, "POST", args, name=args.managed_kind.named(args),
                                        suffix=MANAGED_ROLLBACK_SUFFIX, body={"revision": args.to},
                                        revision=managed_revision(client, args)))


def managed_document_entries(kind: ManagedKind, document: Any) -> list[Any]:
    """Return the list of a document, or fail when the text is no document as export writes it."""

    entries = document
    for key in kind.document:
        entries = entries.get(key) if isinstance(entries, dict) else None

    if not isinstance(entries, list):
        raise ClientError(f"this is no document of managed {kind.items}: {kind.place} must be a list")

    return entries


def write_private_file(path: str, text: str) -> None:
    """Write a file only its owner reads, and replace an existing one as a whole."""

    target = Path(path)
    handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=target.name + ".")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def managed_export(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Fetch the managed resources as a document in the syntax of the configuration file. A document of clients
    carries the digests of their secrets, so --file writes it for its owner alone."""

    kind: ManagedKind = args.managed_kind
    try:
        response = client.request("GET", kind.collection + "-export", query=managed_query(args))
    except HTTPClientError as exc:
        raise managed_problem(exc) from None

    entries = managed_document_entries(kind, response.parsed)

    if not args.file:
        return CommandOutcome(response)

    write_private_file(args.file, json.dumps(response.parsed, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

    return CommandOutcome(None, text=f"wrote {len(entries)} managed {kind.items} to {args.file}")


def managed_import_report(exc: HTTPClientError) -> dict[str, Any] | None:
    """Return the report an incomplete import answers with, or none for any other failure."""

    problem = exc.response.parsed if exc.response is not None else None
    if isinstance(problem, dict) and problem.get("type") == PROBLEM_TYPE_PREFIX + MANAGED_IMPORT_INCOMPLETE:
        return problem

    return None


def managed_import_count(report: dict[str, Any], *outcomes: str) -> int:
    """Add up the resources of a report with one of the given outcomes."""

    summary = report.get("summary")
    if not isinstance(summary, dict):
        return 0

    return sum(int(summary.get(outcome) or 0) for outcome in outcomes)


def managed_import_pause(exc: HTTPClientError) -> float:
    """Return how long the server asks to wait before the import is repeated, within a bound."""

    try:
        pause = float(exc.response.headers.get("retry-after", "1")) if exc.response is not None else 1.0
    except ValueError:
        pause = 1.0

    return min(max(pause, 0.0), MANAGED_IMPORT_MAX_PAUSE)


def managed_import_notes(kind: ManagedKind, report: dict[str, Any]) -> tuple[str, ...]:
    """Say why an import is incomplete: every resource that failed with its reason, and how many were left."""

    notes = [f"error: the import is incomplete: {report.get('detail') or 'see the report'}"]

    for entry in list_field(report, kind.list_field):
        problem = entry.get("problem") if isinstance(entry, dict) else None
        if not isinstance(problem, dict):
            continue

        line = f"  {entry.get(kind.id_field)}: {problem.get('title') or problem.get('type')}"
        if problem.get("free_at"):
            line += f"; the identifier is free at {problem['free_at']}"

        notes.append(line)

    skipped = managed_import_count(report, "skipped")
    if skipped:
        notes.append(f"  {skipped} {kind.items} were not attempted; run the import again")

    return tuple(notes)


def managed_import(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Bring the managed resources to the state of a document. An import that leaves resources untried is
    repeated while it makes progress; one that ends with a resource failed or untried has its own exit code."""

    kind: ManagedKind = args.managed_kind
    document = read_json_argument(None, args.document)
    managed_document_entries(kind, document)

    query = managed_query(args, prune="true" if args.prune else None)
    written = 0

    for attempt in range(1, MANAGED_IMPORT_ATTEMPTS + 1):
        try:
            response = client.request("POST", kind.collection + "-import", body=document, query=query)
        except HTTPClientError as exc:
            report = managed_import_report(exc)
            if report is None:
                raise managed_problem(exc) from None

            progress = managed_import_count(report, "created", "replaced", "deleted")
            written += progress

            # Only an import that left resources untried and moved on is worth another request. A resource that
            # failed for a reason of its own fails again, and is named when the import ends.
            if not managed_import_count(report, "skipped") or not progress or attempt == MANAGED_IMPORT_ATTEMPTS:
                return CommandOutcome(exc.response, exit_code=EXIT_IMPORT_INCOMPLETE,
                                      notes=managed_import_notes(kind, report))

            print(f"note: the server cut the import short after {written} writes; continuing", file=sys.stderr, flush=True)
            time.sleep(managed_import_pause(exc))

            continue

        if attempt == 1 or not isinstance(response.parsed, dict):
            return CommandOutcome(response)

        written += managed_import_count(response.parsed, "created", "replaced", "deleted")

        return CommandOutcome(response, notes=(
            f"note: the import took {attempt} requests and {written} writes; the report shows the last request",))

    raise ClientError("the import did not finish")


@dataclass(frozen=True)
class ManagedHelp:
    """ManagedHelp holds the texts of the commands of one kind of managed resource that differ beyond its
    words."""

    create: str
    replace: str
    delete: str
    history: str
    rollback: str
    export: str


def managed_command(parent: Any, kind: ManagedKind, name: str, func: Callable[..., Any], help_text: str, *,
                    named: bool = True, description: str | None = None, epilog: str | None = None,
                    formatter_class: type[argparse.HelpFormatter] = argparse.HelpFormatter,
                    **defaults: Any) -> argparse.ArgumentParser:
    """Add one command on managed resources of a kind: its resource argument, the tenant, and its function."""

    # Without abbreviations "--secret VALUE" is an error instead of a file name taken from a secret.
    parser = parent.add_parser(name, help=help_text, description=description or help_text, allow_abbrev=False,
                               epilog=epilog, formatter_class=formatter_class)
    if named:
        # The destination of a client differs from --client-id, the credential of the caller, which it would
        # overwrite.
        parser.add_argument(kind.id_arg, metavar=kind.id_field)

    if kind.tenants:
        parser.add_argument(TENANT_OPTION, help="act in this tenant (default: the default tenant)")

    parser.set_defaults(func=func, managed_kind=kind, **defaults)

    return parser


def add_managed_write_args(parser: argparse.ArgumentParser, kind: ManagedKind, *, settings: bool,
                           revision: bool) -> None:
    """Add the options of a write: the dry run, the settings, and the revision of a conditional write."""

    parser.add_argument("--dry-run", action="store_true", help="check the request and change nothing")
    if settings:
        parser.add_argument("--data", metavar="JSON", help=f"the {kind.item} settings as a JSON object")
        parser.add_argument("--data-file", metavar="FILE",
                            help=f"read the {kind.item} settings from FILE, or from standard input with '-'")

    if revision:
        parser.add_argument("--revision", type=bounded_int(1, sys.maxsize), metavar="N",
                            help=f"change the {kind.item} only at this revision (default: the revision the server "
                                 "holds when the command starts)")


def add_managed_commands(commands: Any, kind: ManagedKind, texts: ManagedHelp) -> dict[str, argparse.ArgumentParser]:
    """Register the commands that read and change the resources of a kind through the management API, and return
    the parsers of the writes, which a kind extends with options of its own."""

    owners = f"the {kind.items} of the file and the managed {kind.items}" if kind.file_owned else f"the {kind.items}"
    listing = managed_command(commands, kind, "list", managed_list, f"list {owners}", named=False, local_object=True)
    if kind.file_owned:
        listing.add_argument("--source", choices=("file", "managed"), help=f"list the {kind.items} of one owner only")

    show_help = f"show one {kind.item}; one of the file by {kind.id_field} and owner only" if kind.file_owned \
        else f"show one {kind.item}"
    managed_command(commands, kind, "show", managed_show, show_help)

    create = managed_command(commands, kind, "create", managed_create, f"create a managed {kind.item}", named=False,
                             description=texts.create)
    create.add_argument(kind.id_arg, metavar=kind.id_field, nargs="?",
                        help=f"the {kind.id_field}, when the settings do not name it")
    add_managed_write_args(create, kind, settings=True, revision=False)

    replace = managed_command(commands, kind, "replace", managed_replace, f"replace the settings of a managed {kind.item}",
                              description=texts.replace)
    add_managed_write_args(replace, kind, settings=True, revision=True)

    delete = managed_command(commands, kind, "delete", managed_delete, texts.delete)
    add_managed_write_args(delete, kind, settings=False, revision=True)

    managed_command(commands, kind, "history", managed_history,
                    f"show the versions the store keeps of a managed {kind.item}", description=texts.history)

    rollback = managed_command(commands, kind, "rollback", managed_rollback,
                               f"restore the settings of an earlier version of a managed {kind.item}",
                               description=texts.rollback)
    rollback.add_argument("--to", type=bounded_int(1, sys.maxsize), metavar="REVISION", required=True,
                          help="the revision of the version to restore, as history shows it")
    add_managed_write_args(rollback, kind, settings=False, revision=True)

    export = managed_command(commands, kind, "export", managed_export, f"write the managed {kind.items} as a document",
                             named=False, description=texts.export)
    export.add_argument("--file", metavar="FILE",
                        help="write the document to FILE, readable by its owner only, instead of printing it")

    importer = managed_command(commands, kind, "import", managed_import,
                               f"bring the managed {kind.items} to the state of a document", named=False,
                               description=f"Send a document as export writes it. {kind.items.capitalize()} the server "
                                           f"does not hold are created, {kind.items} that differ are replaced, the "
                                           "others are left alone; the document decides, whatever another caller "
                                           f"stored. A document that breaks a rule changes nothing. "
                                           "Run it again after an incomplete import: every write only moves a "
                                           f"{kind.item} towards the document.",
                               epilog=managed_import_exit_help(kind), formatter_class=argparse.RawDescriptionHelpFormatter)
    importer.add_argument("document", metavar="FILE", help="the document, or '-' for standard input")
    importer.add_argument("--prune", action="store_true",
                          help=f"also delete the managed {kind.items} the document does not name; with an empty list "
                               f"that is every managed {kind.item}" + (" of the tenant" if kind.tenants else ""))
    importer.add_argument("--dry-run", action="store_true", help="report what the import would do and change nothing")

    return {"create": create, "replace": replace}


def managed_import_exit_help(kind: ManagedKind) -> str:
    """Return the exit codes of the import of a kind."""

    return f"""exit codes:
  0  every {kind.item} is in the state of the document (with --dry-run: nothing would fail)
  9  incomplete: a {kind.item} failed, or {kind.items} were left when the store stopped answering; the report names them
  1  any other error (a document the server refuses, HTTP 401/403/404, transport)
  2  command-line usage error"""


OIDC_CLIENT_HELP = ManagedHelp(
    create="Create a managed client from a JSON object of its settings. Without --secret-file or --ask-secret the "
           "server generates the secret of a client that signs in with one and the answer shows it once. A secret is "
           "never an argument.",
    replace="Replace every setting of a managed client with the JSON object given; the output of show can be edited "
            "and sent back. The secret and the creation time stay.",
    delete="delete a managed client; its tokens and consents end with it",
    history="Show the newest versions of a managed client, oldest first: when, by whom and by which operation each was "
            "stored, what it did to the secret, and its settings. No version carries a secret or its digest. The "
            "revision of a version is what rollback --to takes.",
    rollback="Store the settings of the version --to names as the newest version, as a replace with them would. The "
             "client keeps its secret and its creation time; a version without a secret drops it, and one that needs a "
             "secret while the client holds none brings a generated secret, shown once. A deleted client cannot be "
             "rolled back.",
    export="Fetch the managed clients of a tenant as a document in the syntax of the configuration file "
           "(identity.oidc.clients), as JSON, which the loader of the configuration file reads as YAML. The document "
           "carries the digests of the client secrets and no secret; the call needs the configuration write scope. "
           "Clients of the configuration file are no part of it.",
)

SAML_SERVICE_PROVIDER_HELP = ManagedHelp(
    create="Create a managed SAML service provider from a JSON object of its settings, under the names of the "
           "configuration file. Its URLs must lie within the patterns of identity.saml.managed_service_providers.",
    replace="Replace every setting of a managed service provider with the JSON object given; the output of show can be "
            "edited and sent back. The creation time stays.",
    delete="delete a managed service provider; it stops serving logins and logouts",
    history="Show the newest versions of a managed service provider, oldest first: when, by whom and by which "
            "operation each was stored, and its settings. The revision of a version is what rollback --to takes.",
    rollback="Store the settings of the version --to names as the newest version, as a replace with them would. The "
             "service provider keeps its creation time. A deleted service provider cannot be rolled back.",
    export="Fetch the managed service providers of a tenant as a document in the syntax of the configuration file "
           "(identity.saml.service_providers), as JSON; the call needs the configuration write scope. Service "
           "providers of the configuration file are no part of it.",
)


def add_managed_client_commands(commands: Any) -> None:
    """Register the commands that read and change clients through the management API, with the options of their
    secrets and keys."""

    writes = add_managed_commands(commands, OIDC_CLIENTS, OIDC_CLIENT_HELP)
    secret_file_help = ("read the secret from FILE, or from standard input with '-'; one line break at the end is "
                        "not part of the secret")

    for parser in writes.values():
        parser.add_argument("--public-key-file", metavar="FILE",
                            help="read the PEM-encoded public key of a client that signs in with "
                                 f"{OIDC_CLIENT_KEY_AUTH_METHOD} from FILE; it takes the place of a key in the settings")

    writes["create"].add_argument("--secret-file", metavar="FILE", help=secret_file_help)
    writes["create"].add_argument("--ask-secret", action="store_true", help="ask for the secret twice without echo")

    secret = commands.add_parser("secret", help="change the secret of a managed client that signs in with one")
    secrets = secret.add_subparsers(dest="secret_command", required=True)
    managed_command(secrets, OIDC_CLIENTS, "rotate", oidc_clients_secret_rotate,
                    "let the server generate a new secret and show it once")
    setter = managed_command(secrets, OIDC_CLIENTS, "set", oidc_clients_secret_set,
                             "set a secret from a prompt, a file or standard input",
                             description="Set the secret of a managed client that signs in with one. The secret is "
                                         "asked for twice, or read from a file or standard input, and is never an "
                                         "argument.")
    setter.add_argument("--secret-file", metavar="FILE", help=secret_file_help)


def add_saml_commands(subcommands: Any) -> None:
    """Register the SAML commands: the managed service providers."""

    saml = subcommands.add_parser("saml", help="SAML service providers")
    saml_commands = saml.add_subparsers(dest="saml_command", required=True)
    providers = saml_commands.add_parser("service-providers", help="SAML service providers of the file and managed ones")
    commands = providers.add_subparsers(dest="service_providers_command", required=True)

    for parser in add_managed_commands(commands, SAML_SERVICE_PROVIDERS, SAML_SERVICE_PROVIDER_HELP).values():
        parser.add_argument("--cert-file", metavar="FILE",
                            help="read the PEM-encoded signing certificate of the service provider from FILE; it "
                                 "takes the place of a certificate in the settings")


LIST_HELP = ManagedHelp(
    create="Create a managed list. The type (strings, networks or domains) is fixed once the list exists; the "
           "elements come from --elements-file, one per line, or from the JSON object of --data or --data-file.",
    replace="Replace every element of a managed list with those of --elements-file or of the JSON object given; the "
            "output of show can be edited and sent back. The type stays.",
    delete="delete a managed list; a policy condition on it can no longer be decided, an allowlist on it admits "
           "nothing, and relay domains on it know no domain",
    history="Show the newest versions of a managed list, oldest first: when, by whom and by which operation each was "
            "stored, and its elements. The revision of a version is what rollback --to takes.",
    rollback="Store the elements of the version --to names as the newest version, as a replace with them would. A "
             "deleted list cannot be rolled back.",
    export="Fetch the managed lists as a document, as JSON: the lists under \"lists\". The call needs the "
           "configuration write scope.",
)


def add_list_commands(subcommands: Any) -> None:
    """Register the commands of the managed lists, with add and remove of single elements."""

    lists = subcommands.add_parser("lists", help="managed lists the policy and the auth controls reference")
    commands = lists.add_subparsers(dest="lists_command", required=True)
    elements_help = "read the elements from FILE, one per line, or from standard input with '-'; empty lines and " \
                    "lines starting with # are skipped"

    writes = add_managed_commands(commands, LISTS, LIST_HELP)
    writes["create"].add_argument("--type", choices=("strings", "networks", "domains"), help="the type of the elements")
    writes["create"].set_defaults(list_new=True)

    for parser in writes.values():
        parser.add_argument("--description", help="a description of at most 256 characters")
        parser.add_argument("--elements-file", metavar="FILE", help=elements_help)

    for change, verb in (("add", "add elements to"), ("remove", "remove elements from")):
        parser = managed_command(commands, LISTS, change, lists_change, f"{verb} a managed list",
                                 description=f"Read the list, {verb.split()[0]} the elements and replace the list at "
                                             "the revision read. An element the list holds already, or does not "
                                             "hold, changes nothing and is noted.",
                                 list_change=change)
        parser.add_argument("elements", nargs="*", metavar="ELEMENT", help="an element")
        parser.add_argument("--elements-file", metavar="FILE", help=elements_help)
        add_managed_write_args(parser, LISTS, settings=False, revision=True)


def add_oidc_client_commands(oidc_commands: Any) -> None:
    """Register the OIDC client commands."""

    clients = oidc_commands.add_parser("clients", help="OIDC clients: managed clients and the digest helper")
    commands = clients.add_subparsers(dest="clients_command", required=True)
    add_managed_client_commands(commands)
    description = ("Print the SHA-256 digest of a client secret as the value of the configuration key "
                   "client_secret_digest. The digest is computed locally; nothing is sent to a server. The secret "
                   "is asked for twice, or read from a file or standard input, and is never an argument.")
    # Without abbreviations "--secret VALUE" is an error instead of a file name taken from a secret.
    digest = commands.add_parser("digest", help="print the digest of a client secret for client_secret_digest",
                                 description=description, allow_abbrev=False)
    digest.add_argument("--secret-file", metavar="FILE",
                        help="read the secret from FILE, or from standard input with '-', instead of asking for "
                             "it; one line break at the end is not part of the secret")
    digest.set_defaults(func=oidc_client_secret_digest, offline=True)


def tenant_query(args: argparse.Namespace) -> dict[str, str] | None:
    """Restrict a management request to the tenant named on the command line; no tenant means every tenant."""

    tenant = getattr(args, "tenant", None)
    return {"tenant": tenant} if tenant else None


def oidc_sessions_list(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """List OIDC sessions for a user identifier."""

    user_id = urllib.parse.quote(args.user_id, safe="")
    return client.get(f"/api/v1/oidc/sessions/{user_id}", query=tenant_query(args))


def oidc_sessions_delete(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Delete all or one OIDC session for a user identifier."""

    user_id = urllib.parse.quote(args.user_id, safe="")
    if args.token:
        token = urllib.parse.quote(args.token, safe="")
        return client.delete(f"/api/v1/oidc/sessions/{user_id}/{token}", query=tenant_query(args))

    return client.delete(f"/api/v1/oidc/sessions/{user_id}", query=tenant_query(args))


def config_status(client: NauthilusClient, _args: argparse.Namespace) -> Response:
    """Read the active configuration generation and the last reload result of the answering instance."""

    return client.get(CONFIG_PATH + "status")


def config_control(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Validate or reload the configuration document and map the reported outcome to the exit code."""

    try:
        response = client.post(CONFIG_PATH + args.config_command)
    except HTTPClientError as exc:
        if exc.status not in CONFIG_REPORT_STATUSES or exc.response is None:
            raise
        response = exc.response

    report = response.parsed if isinstance(response.parsed, dict) else {}
    outcome = report.get("outcome")
    if outcome not in CONFIG_OUTCOME_EXIT_CODES:
        raise ClientError(f"configuration {args.config_command} returned no known outcome (HTTP {response.status})")

    return CommandOutcome(response, exit_code=CONFIG_OUTCOME_EXIT_CODES[outcome], notes=config_report_notes(report))


def config_report_notes(report: dict[str, Any]) -> tuple[str, ...]:
    """Render the reasons of a configuration report that is not a plain success as stderr notes."""

    outcome = report.get("outcome")
    if CONFIG_OUTCOME_EXIT_CODES.get(outcome) == EXIT_OK:
        return ()

    notes = [f"configuration outcome: {outcome}"]
    notes += [f"restart-bound class changed: {name}" for name in list_field(report, "restart_classes")]
    notes += [f"reason: {message}" for message in list_field(report, "errors")]

    return tuple(notes)


def add_config_commands(subcommands: Any) -> None:
    """Register the configuration state and control commands."""

    description = "configuration state and control of the answering instance"
    config = subcommands.add_parser("config", help=description, description=description, epilog=CONFIG_EXIT_HELP,
                                    formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = config.add_subparsers(dest="config_command", required=True)
    commands.add_parser("status", help="show the active generation and the last reload result").set_defaults(
        func=config_status)
    for name, help_text in (("validate", "check the on-disk document without publishing it"),
                            ("reload", "reload the on-disk document, like the reload signal")):
        commands.add_parser(name, help=help_text, description=help_text, epilog=CONFIG_EXIT_HELP,
                            formatter_class=argparse.RawDescriptionHelpFormatter).set_defaults(func=config_control)


def webauthn_device_body(args: argparse.Namespace) -> dict[str, Any]:
    """Build the identity and backend selection shared by WebAuthn device requests."""

    return compact({"username": args.user, "backend": args.backend, "backend_name": args.backend_name})


def tenant_headers(args: argparse.Namespace) -> dict[str, str]:
    """Name the tenant of a management request in the default tenant header; no tenant means the server default."""

    tenant = getattr(args, "tenant", None)
    return {TENANT_HEADER: tenant} if tenant else {}


def webauthn_devices_list(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """List the registered WebAuthn devices of one identity."""

    return client.request("POST", WEBAUTHN_DEVICES_PATH + "/list", body=webauthn_device_body(args), headers=tenant_headers(args))


def webauthn_devices_delete(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Delete one WebAuthn device of an identity, or all of them."""

    body = webauthn_device_body(args)
    if args.all:
        body["all"] = True
    else:
        body["device_id"] = args.device_id

    return client.request("DELETE", WEBAUTHN_DEVICES_PATH, body=body, headers=tenant_headers(args))


def add_mfa_commands(subcommands: Any) -> None:
    """Register the MFA device administration commands."""

    mfa = subcommands.add_parser("mfa", help="MFA device administration")
    mfa_sub = mfa.add_subparsers(dest="mfa_command", required=True)
    webauthn = mfa_sub.add_parser("webauthn", help="WebAuthn devices of one identity")
    webauthn_sub = webauthn.add_subparsers(dest="webauthn_command", required=True)

    devices_list = webauthn_sub.add_parser("list", help="list the registered devices of a user")
    devices_delete = webauthn_sub.add_parser("delete", help="delete one device of a user, or all of them")
    for parser in (devices_list, devices_delete):
        parser.add_argument("user")
        parser.add_argument("--backend", choices=("lua", "ldap", "plugin"), help="MFA backend type (server default: lua)")
        parser.add_argument("--backend-name", help="named backend instance (server default: the default backend)")
        parser.add_argument(TENANT_OPTION, help=f"tenant of the identity, sent as {TENANT_HEADER} (server default: the listener tenant)")

    selection = devices_delete.add_mutually_exclusive_group(required=True)
    selection.add_argument("--device-id", help="device id from 'mfa webauthn list'")
    selection.add_argument("--all", action="store_true", help="delete every device of the user")

    devices_list.set_defaults(func=webauthn_devices_list)
    devices_delete.set_defaults(func=webauthn_devices_delete)


def raw_request(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Send a raw request to a backchannel endpoint."""

    body = read_json_argument(args.data, args.data_file)
    return client.request(
        args.method.upper(),
        args.path,
        body=body,
        query=parse_key_values(args.query),
        headers=parse_key_values(args.header),
        authenticated=not args.no_auth,
    )


def openapi_fetch(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Fetch the management OpenAPI document."""

    suffix = "yaml" if args.format == "yaml" else "json"
    return client.get(f"/api/v1/openapi.{suffix}")


def async_status(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Read one async job status."""

    return client.get(f"/api/v1/async/jobs/{urllib.parse.quote(args.job_id, safe='')}")


def token_status(client: NauthilusClient, _args: argparse.Namespace) -> dict[str, Any]:
    """Return token cache status."""

    return client.token_status()


def token_clear(client: NauthilusClient, _args: argparse.Namespace) -> dict[str, Any]:
    """Clear the token cache."""

    return client.clear_token_cache()


def add_wait_args(parser: argparse.ArgumentParser, *, include_switch: bool = True) -> None:
    """Add async wait controls to a subparser."""

    if include_switch:
        parser.add_argument("--wait", action="store_true", help="wait for async job completion")
    parser.add_argument("--wait-timeout", type=float, default=60.0, help="maximum seconds to wait")
    parser.add_argument("--wait-interval", type=float, default=1.0, help="seconds between status polls")


def uses_basic_credentials(client: NauthilusClient) -> bool:
    """Report whether the client authenticates with backchannel Basic credentials only."""

    return bool(not client.config.bearer_token and client.config.basic_user and client.config.basic_password)


def require_bearer(client: NauthilusClient, requirement: str) -> None:
    """Reject Basic-only backchannel credentials for operations that accept bearer tokens only."""

    if uses_basic_credentials(client):
        raise ClientError(requirement)


def require_reputation_bearer(client: NauthilusClient) -> None:
    """Reject Basic backchannel credentials, which cannot authorize reputation administration."""

    require_bearer(client, REPUTATION_BEARER_REQUIRED)


def send_reputation(client: NauthilusClient, method: str, path: str, body: dict[str, Any], *,
                    mutation: bool) -> Response:
    """Send one bounded administrative operation without retrying uncertain mutations."""

    require_reputation_bearer(client)
    if len(json.dumps(body).encode("utf-8")) > REPUTATION_MAX_BODY:
        raise ClientError(f"reputation request exceeds {REPUTATION_MAX_BODY} bytes")
    try:
        return client.request(method, "/api/v1/custom/reputation/" + path, body=body)
    except (ClientError, OSError, http.client.HTTPException) as exc:
        if isinstance(exc, HTTPClientError) and 400 <= exc.status < 500 and exc.status != 408:
            raise
        if mutation:
            raise ClientError("reputation mutation failed; outcome may be unknown. Inspect lookup/status before retrying the same change.") from exc
        raise


def reputation_request(client: NauthilusClient, args: argparse.Namespace) -> Response:
    """Build one administrative request from CLI arguments and send it once."""

    require_reputation_bearer(client)
    body = {field: getattr(args, field) for field in args.reputation_fields if getattr(args, field, None) is not None}
    if "kind" in body:
        if bool(args.subject) == bool(args.subject_file):
            raise ClientError("provide exactly one subject or --subject-file")
        body["subject"] = args.subject
        if args.subject_file:
            with Path(args.subject_file).open("rb") as source:
                subject = source.read(515)
                if len(subject) > 514:
                    raise ClientError("subject file exceeds the bounded input size")
                body["subject"] = subject.decode("utf-8").removesuffix("\n").removesuffix("\r")
        if not body["subject"] or len(body["subject"].encode("utf-8")) > 512:
            raise ClientError("subject must contain 1 to 512 UTF-8 bytes")
    if args.reputation_action:
        body["action"] = args.reputation_action
    return send_reputation(client, args.reputation_method, args.reputation_path, body,
                           mutation=args.reputation_mutation)


def reputation_ttl(value: str) -> int:
    """Require an explicit bounded lifetime; zero deliberately means no expiry."""

    seconds = int(value)
    if not 0 <= seconds <= REPUTATION_MAX_TTL:
        raise argparse.ArgumentTypeError(f"TTL must be between 0 and {REPUTATION_MAX_TTL} seconds")
    return seconds


def reputation_import_ttl(expires_at: int, now: float) -> int | None:
    """Convert an absolute expiry into ttl_seconds; 0 stays non-expiring and None means already expired."""

    if expires_at == 0:
        return 0

    # Round the clock up so the relative lifetime never outlives the absolute expiry.
    remaining = expires_at - math.ceil(now)
    return remaining if remaining > 0 else None


def reputation_import_body(entry: dict[str, Any], ttl_seconds: int) -> dict[str, Any]:
    """Map one artifact entry to the override PUT body; creator is derived server-side and never sent."""

    body = {field: entry[field] for field in ("kind", "subject", "band", "reason", "origin", "audit_id")}
    body.update(slot="active", ttl_seconds=ttl_seconds)
    return body


def reputation_import_problem(entry: Any, now: float) -> str | None:
    """Return the first validation problem of one artifact entry, or None when it can be applied."""

    if not isinstance(entry, dict):
        return "entry must be a JSON object"
    missing, unknown = REPUTATION_IMPORT_ENTRY_KEYS - entry.keys(), entry.keys() - REPUTATION_IMPORT_ENTRY_KEYS
    if missing:
        return "missing fields: " + ", ".join(sorted(missing))
    if unknown:
        return "unknown fields: " + ", ".join(sorted(unknown))
    for field in ("kind", "subject", "band", "reason", "creator", "audit_id", "origin"):
        if not isinstance(entry[field], str):
            return f"{field} must be a string"
    if entry["kind"] not in REPUTATION_KINDS:
        return "kind must be one of " + ", ".join(REPUTATION_KINDS)
    if entry["band"] not in REPUTATION_BANDS:
        return "band must be one of " + ", ".join(REPUTATION_BANDS)
    if not 1 <= len(entry["subject"].encode("utf-8")) <= 512:
        return "subject must contain 1 to 512 UTF-8 bytes"
    for field in ("reason", "origin"):
        if not REPUTATION_IDENTIFIER.fullmatch(entry[field]):
            return f"{field} must match {REPUTATION_IDENTIFIER.pattern}"
    audit_id = entry["audit_id"]
    if not 1 <= len(audit_id.encode("utf-8")) <= 128 or audit_id.strip() != audit_id or any(
            ord(character) < 32 or ord(character) == 127 for character in audit_id):
        return "audit_id must contain 1 to 128 bytes without control characters or surrounding whitespace"
    expires_at = entry["expires_at"]
    if isinstance(expires_at, bool) or not isinstance(expires_at, int) or not 0 <= expires_at <= REPUTATION_IMPORT_MAX_EXPIRES_AT:
        return "expires_at must be an absolute Unix time in seconds; 0 means non-expiring"
    ttl_seconds = reputation_import_ttl(expires_at, now)
    if ttl_seconds is not None and ttl_seconds > REPUTATION_MAX_TTL:
        return f"expires_at is more than {REPUTATION_MAX_TTL} seconds in the future"
    if len(json.dumps(reputation_import_body(entry, ttl_seconds or 0)).encode("utf-8")) > REPUTATION_MAX_BODY:
        return f"override request exceeds {REPUTATION_MAX_BODY} bytes"
    return None


def load_reputation_import(path: str, now: float) -> list[dict[str, Any]]:
    """Load and validate a whole static import artifact before any request is sent."""

    with Path(path).open("rb") as source:
        raw = source.read(REPUTATION_IMPORT_MAX_BYTES + 1)
    if len(raw) > REPUTATION_IMPORT_MAX_BYTES:
        raise ClientError(f"import artifact exceeds {REPUTATION_IMPORT_MAX_BYTES} bytes")
    try:
        artifact = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except ValueError as exc:
        raise ClientError(f"import artifact is not valid JSON: {exc}") from exc

    if not isinstance(artifact, dict) or artifact.get("schema") != REPUTATION_IMPORT_SCHEMA:
        raise ClientError(f"import artifact schema must be {REPUTATION_IMPORT_SCHEMA!r}")
    unknown = artifact.keys() - REPUTATION_IMPORT_KEYS
    if unknown:
        raise ClientError("import artifact has unknown top-level fields: " + ", ".join(sorted(unknown)))
    entries = artifact.get("overrides")
    if not isinstance(entries, list):
        raise ClientError("import artifact field 'overrides' must be a list")

    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(entries):
        problem = reputation_import_problem(entry, now)
        if problem is None:
            key = (entry["kind"], entry["subject"])
            problem = "duplicate kind and subject" if key in seen else None
            seen.add(key)
        if problem is not None:
            problems.append(f"overrides[{index}]: {problem}")
    if problems:
        raise ClientError("invalid import artifact; nothing was applied:\n  " + "\n  ".join(problems))

    return entries


def reputation_override_import(client: NauthilusClient, args: argparse.Namespace) -> dict[str, Any]:
    """Apply every override of a validated static import artifact sequentially and without retries."""

    entries = load_reputation_import(args.artifact, time.time())
    require_reputation_bearer(client)
    creators = sorted({entry["creator"] for entry in entries})
    if creators:
        print("note: artifact creator " + ", ".join(map(repr, creators))
              + " is ignored; the server records the authenticated token identity", file=sys.stderr)

    results: list[dict[str, Any]] = []
    stopped = False
    for entry in entries:
        result: dict[str, Any] = {"kind": entry["kind"], "subject": entry["subject"], "audit_id": entry["audit_id"]}
        # Recompute the lifetime right before each request so slow batches do not extend expiries.
        ttl_seconds = reputation_import_ttl(entry["expires_at"], time.time())
        if stopped:
            result["status"] = "not-attempted"
        elif ttl_seconds is None:
            result.update(status="skipped-expired", expires_at=entry["expires_at"])
        else:
            try:
                send_reputation(client, "PUT", "override", reputation_import_body(entry, ttl_seconds), mutation=True)
                result.update(status="applied", ttl_seconds=ttl_seconds)
            except ClientError as exc:
                result.update(status="failed", error=str(exc))
                stopped = not args.continue_on_error
        results.append(result)
        details = " ".join(f"{key}={value}" for key, value in result.items() if key != "status")
        print(f"{result['status']} {details}", file=sys.stderr, flush=True)

    counts = {status: sum(1 for result in results if result["status"] == status)
              for status in ("applied", "skipped-expired", "failed", "not-attempted")}
    return {"requested": len(entries), "applied": counts["applied"], "skipped_expired": counts["skipped-expired"],
            "failed": counts["failed"], "not_attempted": counts["not-attempted"], "results": results}


def add_reputation_arguments(parser: argparse.ArgumentParser, *, subject: bool, audit: bool) -> list[str]:
    """Share exact subject and audit arguments without exposing actor or storage keys."""

    fields = []
    if subject:
        parser.add_argument("kind", choices=REPUTATION_KINDS)
        parser.add_argument("subject", nargs="?", help="exact subject; use --subject-file to keep it out of process arguments")
        parser.add_argument("--subject-file", help="read one exact subject from a private UTF-8 file")
        fields.append("kind")
    if audit:
        for field in ("reason", "origin", "audit_id"):
            parser.add_argument("--" + field.replace("_", "-"), required=True)
            fields.append(field)
    return fields


def add_reputation_commands(subcommands: Any) -> None:
    """Expose the supported Management API through the existing operator client."""

    reputation = subcommands.add_parser("reputation", help="administrative reputation lookup, overrides and allocation recovery")
    commands = reputation.add_subparsers(dest="reputation_command", required=True)
    lookup = commands.add_parser("lookup", help="inspect one exact subject through primary storage")
    lookup.set_defaults(func=reputation_request, reputation_fields=add_reputation_arguments(lookup, subject=True, audit=False),
                        reputation_method="POST", reputation_path="lookup", reputation_action=None, reputation_mutation=False)
    override = commands.add_parser("override", help="audited operator exceptions")
    overrides = override.add_subparsers(dest="override_command", required=True)
    for operation, method in (("put", "PUT"), ("delete", "DELETE")):
        command = overrides.add_parser(operation)
        fields = add_reputation_arguments(command, subject=True, audit=True)
        command.add_argument("--slot", choices=("active", "previous"), default="active")
        command.add_argument("--previous-audit", required=operation == "delete", help="current override audit ID for optimistic replacement/removal")
        fields.extend(("slot", "previous_audit"))
        if operation == "put":
            command.add_argument("--band", choices=REPUTATION_BANDS, required=True)
            command.add_argument("--ttl-seconds", type=reputation_ttl, required=True, help="explicit expiry; 0 means non-expiring")
            fields.extend(("band", "ttl_seconds"))
        command.set_defaults(func=reputation_request, reputation_fields=fields, reputation_method=method,
                             reputation_path="override", reputation_action=None, reputation_mutation=True)
    importer = overrides.add_parser("import", help=f"apply the overrides of a {REPUTATION_IMPORT_SCHEMA} artifact")
    importer.add_argument("artifact", help="artifact written by scripts/convert-static-reputation.py")
    importer.add_argument("--continue-on-error", action="store_true", help="continue after per-entry failures")
    importer.set_defaults(func=reputation_override_import, local_object=True, fail_on_entry_errors=True)
    allocation = commands.add_parser("allocation", help="inspect or fence writers before allocation-key rotation")
    allocations = allocation.add_subparsers(dest="allocation_command", required=True)
    for action in ("status", "drain"):
        command = allocations.add_parser(action)
        fields = add_reputation_arguments(command, subject=False, audit=action == "drain")
        command.set_defaults(func=reputation_request, reputation_fields=fields, reputation_method="POST",
                             reputation_path="allocation", reputation_action=action, reputation_mutation=action == "drain")


def json_path(payload: Any, *keys: str) -> Any:
    """Return a nested JSON object value, or None when a level is missing or not an object."""

    for key in keys:
        if not isinstance(payload, dict):
            return None
        payload = payload.get(key)

    return payload


def list_field(payload: Any, field: str) -> list[Any]:
    """Return a JSON list field, treating a missing or malformed field as empty."""

    value = json_path(payload, field)
    return value if isinstance(value, list) else []


def compact(fields: dict[str, Any]) -> dict[str, Any]:
    """Drop unset optional fields so a request body carries only what the operator asked for."""

    return {key: value for key, value in fields.items() if value is not None}


def checked_text(check: Callable[[str], bool], description: str) -> Callable[[str], str]:
    """Build an argparse type that keeps the operator's spelling but rejects values failing a cheap local check."""

    def parse(value: str) -> str:
        try:
            valid = check(value)
        except ValueError:
            valid = False

        if not valid:
            raise argparse.ArgumentTypeError(f"must be {description}")

        return value

    return parse


def pattern_check(pattern: re.Pattern[str]) -> Callable[[str], bool]:
    """Return a check that accepts full matches of pattern only."""

    return lambda value: pattern.fullmatch(value) is not None


def is_ip_address(value: str) -> bool:
    """Accept one literal IPv4 or IPv6 address; ipaddress raises ValueError otherwise."""

    return ipaddress.ip_address(value) is not None


def is_cidr_network(value: str) -> bool:
    """Accept one network in CIDR notation; host bits are left for the server to judge."""

    return "/" in value and ipaddress.ip_network(value, strict=False) is not None


def bounded_int(minimum: int, maximum: int) -> Callable[[str], int]:
    """Build an argparse type that accepts decimal integers within an inclusive range."""

    def parse(value: str) -> int:
        if not re.fullmatch(r"[0-9]{1,9}", value) or not minimum <= int(value) <= maximum:
            raise argparse.ArgumentTypeError(f"must be an integer between {minimum} and {maximum}")

        return int(value)

    return parse


def rfc3339_timestamp(value: str) -> datetime:
    """Parse an RFC3339 timestamp with an explicit offset; digits beyond microseconds are truncated."""

    match = RFC3339_TIMESTAMP.fullmatch(value)
    if match:
        base, fraction, offset = match.groups()
        micros = "." + fraction[:6].ljust(6, "0") if fraction else ""
        try:
            return datetime.fromisoformat(base + micros + ("+00:00" if offset == "Z" else offset))
        except ValueError:
            pass

    raise argparse.ArgumentTypeError("must be an RFC3339 timestamp with offset, for example 2026-11-17T08:00:00Z")


def format_rfc3339(value: datetime) -> str:
    """Render an aware timestamp as RFC3339, using Z for UTC."""

    text = value.isoformat()
    return text[:-6] + "Z" if text.endswith("+00:00") else text


def history_duration(value: str) -> timedelta:
    """Parse a positive --since duration such as 30m, 2h or 7d."""

    match = SUPPORT_DURATION.fullmatch(value)
    if not match:
        raise argparse.ArgumentTypeError("must be a duration such as 30m, 2h or 7d")

    return timedelta(seconds=int(match.group(1)) * SUPPORT_DURATION_SECONDS[match.group(2)])


def history_window(args: argparse.Namespace) -> dict[str, str]:
    """Resolve --since or --from/--until into a validated window of at most SUPPORT_MAX_WINDOW."""

    if args.since is not None and (args.window_from is not None or args.window_until is not None):
        raise ClientError("use either --since or --from/--until, not both")

    if args.since is not None:
        until = datetime.fromtimestamp(int(time.time()), tz=timezone.utc)
        start = until - args.since
    elif args.window_from is not None and args.window_until is not None:
        start, until = args.window_from, args.window_until
    else:
        raise ClientError("a time window is required: use --since DURATION or both --from and --until")

    if start >= until:
        raise ClientError("--from must be earlier than --until")

    if until - start > SUPPORT_MAX_WINDOW:
        raise ClientError(f"the time window exceeds {SUPPORT_MAX_WINDOW.days} days; narrow --since or --from/--until")

    return {"from": format_rfc3339(start), "until": format_rfc3339(until)}


def history_subject(args: argparse.Namespace) -> dict[str, str] | None:
    """Return the selected login or account subject, or None when neither was given."""

    if args.login:
        return {"login": args.login}

    if args.account:
        return {"account": args.account}

    return None


def history_page(args: argparse.Namespace) -> dict[str, Any]:
    """Return the page selector; an empty selector lets the server choose its default limit."""

    return compact({"limit": args.limit, "cursor": args.cursor})


def history_body(args: argparse.Namespace, fields: dict[str, Any]) -> dict[str, Any]:
    """Wrap command-specific fields in the versioned envelope shared by every history request."""

    return compact({"schema_version": SUPPORT_SCHEMA_VERSION, **fields, "audit_reference": args.audit_reference})


def attempts_search_body(args: argparse.Namespace) -> dict[str, Any]:
    """Build the body of an authentication-attempt search."""

    filters = {**history_window(args), "client_ip": args.client_ip, "protocol": args.protocol,
               "oidc_client_id": args.oidc_client_id, "saml_entity_id": args.saml_entity_id}
    output = {"include_ban_context": True if args.include_ban_context else None, "response_mode": args.response_mode}

    return history_body(args, {"subject": history_subject(args), "filter": compact(filters), "page": history_page(args),
                               **compact(output)})


def attempt_detail_body(args: argparse.Namespace) -> dict[str, Any]:
    """Build the body of an authentication-attempt detail lookup."""

    return history_body(args, {"attempt_id": args.attempt_id, "around": format_rfc3339(args.around),
                               "subject": history_subject(args)})


def bans_search_body(args: argparse.Namespace) -> dict[str, Any]:
    """Build the body of a brute-force ban search for exactly one IP address or network."""

    target = {"ip": args.ip} if args.ip else {"network": args.network}
    filters = {**history_window(args), "ban_ref": args.ban_ref}

    return history_body(args, {"target": target, "filter": compact(filters), "subject": history_subject(args),
                               "page": history_page(args)})


@dataclass(frozen=True)
class HistoryQuery:
    """HistoryQuery describes one support history endpoint, its request body and how followed pages merge."""

    build_body: Callable[[argparse.Namespace], dict[str, Any]]
    merge_fields: tuple[tuple[str, str | None], ...]
    path: str
    result_field: str
    empty_subject: str
    compact_field: str | None = None

    def results_field(self, payload: Any) -> str:
        """Name the list that carries the results of an answer: compact answers carry summaries, not attempts."""

        if self.compact_field and json_path(payload, "response_mode") == "compact":
            return self.compact_field

        return self.result_field


# HISTORY_COVERAGE_FIELDS are the coverage blocks a followed answer merges; ban_history exists only with the ban
# context.
HISTORY_COVERAGE_FIELDS = ("history", "ban_history")

ATTEMPTS_SEARCH = HistoryQuery(attempts_search_body, (("attempts", "attempt_id"), ("attempt_summaries", "attempt_id"),
                                                      ("ban_contexts", "request_id")),
                               "authentication-attempts/search", "attempts", "login", "attempt_summaries")
ATTEMPT_DETAIL = HistoryQuery(attempt_detail_body, (), "authentication-attempts/detail", "attempt", "login")
BANS_SEARCH = HistoryQuery(bans_search_body, (("bans", "ban_ref"), ("releases", None), ("counter_resets", None),
                                              ("unconfirmed_activations", None)),
                           "bruteforce-bans/search", "bans", "ban")


def require_history_credentials(client: NauthilusClient) -> None:
    """Reject requested token scopes that can never authorize the read-only support history API.

    The server decides for Basic credentials: a scoped credential holds the scopes configured for it.
    """

    if uses_basic_credentials(client):
        return
    requested = client.config.scopes.split()
    if not client.config.bearer_token and not any(scope in requested for scope in SUPPORT_HISTORY_SCOPES):
        raise ClientError(f"support history needs the {SUPPORT_READ_SCOPE} scope; request it with --scopes or "
                          "NAUTHILUS_SCOPES")


def history_http_error(exc: HTTPClientError) -> ClientError:
    """Map a rejected history query to its documented exit code, preferring the JSON error code over the status."""

    code = json_path(exc.response.parsed if exc.response else None, "error", "code")
    code = code if isinstance(code, str) and code else None
    exit_code = SUPPORT_ERROR_EXIT_CODES.get(code or "", SUPPORT_STATUS_EXIT_CODES.get(exc.status, EXIT_FAILURE))
    hint = SUPPORT_ERROR_HINTS.get(exit_code) or (SUPPORT_SCOPE_HINT if exc.status in (401, 403) else None)
    message = f"support history query failed with {code or 'HTTP ' + str(exc.status)}: {exc}"

    return ClientError(message + (f"\nhint: {hint}" if hint else ""), exit_code=exit_code)


def send_history(client: NauthilusClient, path: str, body: dict[str, Any]) -> Response:
    """POST one history query; subjects and filters travel only in the JSON body, never in the URL."""

    try:
        response = client.post(SUPPORT_PATH + path, body)
    except HTTPClientError as exc:
        raise history_http_error(exc) from exc
    except http.client.HTTPException as exc:
        raise ClientError(f"support history request failed: {exc!r}") from exc

    if not isinstance(response.parsed, dict):
        raise ClientError("support history response was not a JSON object")

    return response


def history_next_cursor(payload: Any) -> str | None:
    """Return the next page cursor of a processed answer, if any."""

    cursor = json_path(payload, "page", "next_cursor")
    return cursor if isinstance(cursor, str) and cursor else None


def fetch_history_pages(client: NauthilusClient, path: str, body: dict[str, Any], follow: bool) -> list[Response]:
    """Fetch one page, or follow next_cursor with an unchanged query for at most SUPPORT_MAX_PAGES pages."""

    pages = [send_history(client, path, body)]
    cursor = history_next_cursor(pages[-1].parsed)
    while follow and cursor and len(pages) < SUPPORT_MAX_PAGES:
        body = {**body, "page": {**body.get("page", {}), "cursor": cursor}}
        pages.append(send_history(client, path, body))
        cursor = history_next_cursor(pages[-1].parsed)

    return pages


def unique_items(items: Iterable[Any], key: str | None) -> list[Any]:
    """Keep the first occurrence of each item, identified by its key field or else by its canonical JSON form."""

    seen: set[str] = set()
    result: list[Any] = []
    for item in items:
        identity = json_path(item, key) if key else None
        marker = f"key:{identity}" if isinstance(identity, str) else "json:" + json.dumps(item, sort_keys=True)
        if marker not in seen:
            seen.add(marker)
            result.append(item)

    return result


def merge_history_blocks(blocks: list[Any]) -> Any:
    """Keep the last history block, but never let it hide partial availability or conditions of earlier pages."""

    history = blocks[-1]
    if not isinstance(history, dict):
        return history

    merged = dict(history)
    if merged.get("availability") == "available" and any(json_path(block, "availability") != "available"
                                                         for block in blocks):
        merged["availability"] = "partial"

    merged["conditions"] = unique_items((condition for block in blocks for condition in list_field(block, "conditions")),
                                        None)

    return merged


def merge_history_pages(query: HistoryQuery, pages: list[Response]) -> Response:
    """Merge followed pages into one answer: deduplicated lists, the last page's blocks and the page count."""

    payloads = [page.parsed for page in pages]
    merged = dict(payloads[-1])
    for field, key in query.merge_fields:
        if any(field in payload for payload in payloads):
            merged[field] = unique_items((item for payload in payloads for item in list_field(payload, field)), key)

    for field in HISTORY_COVERAGE_FIELDS:
        if any(field in payload for payload in payloads):
            merged[field] = merge_history_blocks([payload.get(field) for payload in payloads])
    if any(payload.get("result_basis") == "matches_found" for payload in payloads):
        merged["result_basis"] = "matches_found"

    merged["pages"] = len(pages)
    last = pages[-1]
    body = json.dumps(merged, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    return Response(last.status, last.reason, last.headers, body, merged)


def history_outcome(query: HistoryQuery, response: Response, follow: bool) -> CommandOutcome:
    """Classify a processed answer by availability; historical login failures never change the exit code."""

    payload = response.parsed
    availability = json_path(payload, "history", "availability")
    conditions = ", ".join(map(str, list_field(json_path(payload, "history"), "conditions"))) or "none"
    exit_code = EXIT_OK
    notes: list[str] = []
    if availability != "available":
        exit_code = EXIT_HISTORY_PARTIAL
        notes.append(f"warning: history availability is {availability or 'unknown'} (conditions: {conditions}); "
                     "the result may be incomplete")

    ban_availability = json_path(payload, "ban_history", "availability")
    if ban_availability not in (None, "available"):
        notes.append(f"warning: brute-force history availability is {ban_availability}; ban contexts may be incomplete")

    result_field = query.results_field(payload)
    if not payload.get(result_field):
        notes.append(f"note: no {result_field} returned (result_basis={payload.get('result_basis')}, "
                     f"conditions: {conditions}); an empty result does not prove that no {query.empty_subject} "
                     "happened")

    cursor = history_next_cursor(payload)
    if follow and cursor:
        notes.append(f"warning: stopped after {SUPPORT_MAX_PAGES} pages; more results remain, continue with "
                     f"--cursor {cursor}")

    return CommandOutcome(response, exit_code, tuple(notes))


def support_history(client: NauthilusClient, args: argparse.Namespace) -> CommandOutcome:
    """Run one read-only support history command and report incomplete history through the exit code."""

    require_history_credentials(client)
    query: HistoryQuery = args.history_query
    follow = getattr(args, "all_pages", False)
    pages = fetch_history_pages(client, query.path, query.build_body(args), follow)
    response = merge_history_pages(query, pages) if follow else pages[0]
    outcome = history_outcome(query, response, follow)

    if getattr(args, "summary", False):
        return dataclass_replace(outcome, text=summarize_history(response.parsed))

    return outcome


# SUMMARY_MISSING renders a field an answer does not carry; older answers lack newer fields, and an absent value
# must never read as a success.
SUMMARY_MISSING = "-"


def summary_value(value: Any) -> str:
    """Render one summary field: lists comma-joined, absent or empty values as SUMMARY_MISSING."""

    if value is None or value == "" or value == []:
        return SUMMARY_MISSING

    if isinstance(value, list):
        return ",".join(summary_value(item) for item in value)

    if isinstance(value, bool):
        return "true" if value else "false"

    return str(value)


def summarize_attempt(item: Any) -> str:
    """Render one attempt as a single line: outcome and its basis, progress, steps, OIDC completion, codes, gaps."""

    steps = (json_path(item, "steps", name) for name in ("primary", "second_factor", "code_issuance", "code_redemption"))
    findings = [json_path(finding, "code") for finding in list_field(item, "findings")]
    fields = [
        ("outcome", f"{summary_value(json_path(item, 'outcome'))}/{summary_value(json_path(item, 'outcome_basis'))}"),
        ("final", summary_value(json_path(item, "final_outcome_observed"))),
        ("progress", summary_value(json_path(item, "progress"))),
        ("steps", "/".join(summary_value(step) for step in steps)),
        ("completion", summary_value(json_path(item, "completion", "state"))),
        ("authentication", summary_value(json_path(item, "completion", "authentication"))),
        ("findings", summary_value(findings)),
        ("gaps", summary_value(list_field(json_path(item, "recording"), "known_gaps"))),
    ]

    return f"{summary_value(json_path(item, 'attempt_id'))} {summary_value(json_path(item, 'kind'))} " + \
        " ".join(f"{name}={value}" for name, value in fields)


def summarize_attempt_summary(item: Any) -> str:
    """Render one compact attempt summary of a compact answer as a single line."""

    fields = [
        ("outcome", f"{summary_value(json_path(item, 'outcome'))}/{summary_value(json_path(item, 'outcome_basis'))}"),
        ("final", summary_value(json_path(item, "final_outcome_observed"))),
        ("reason", summary_value(json_path(item, "reason"))),
        ("findings", summary_value(list_field(item, "finding_codes"))),
        ("ips", summary_value(list_field(item, "client_ips"))),
        ("requests", summary_value(list_field(item, "request_ids"))),
        ("gaps", summary_value(list_field(item, "known_gaps"))),
    ]

    return f"{summary_value(json_path(item, 'attempt_id'))} {summary_value(json_path(item, 'kind'))} " + \
        " ".join(f"{name}={value}" for name, value in fields)


def summarize_ban_context(context: Any) -> list[str]:
    """Render one ban context: a line for the rejected request, then one line per linked ban with its codes."""

    lines = [f"  ban-context {summary_value(json_path(context, 'request_id'))} "
             f"attempt={summary_value(json_path(context, 'attempt_id'))} "
             f"status={summary_value(json_path(context, 'status'))} "
             f"limitations={summary_value(list_field(context, 'limitations'))}"]
    for ban in list_field(context, "bans"):
        counts = json_path(ban, "attribution", "counts")
        subject = sum(value for value in (json_path(counts, "subject_by_account"), json_path(counts, "subject_by_login_claim"))
                      if isinstance(value, int))
        fields = [
            ("network", summary_value(json_path(ban, "network"))),
            ("rule", summary_value(json_path(ban, "rule"))),
            ("activated", summary_value(json_path(ban, "activated_at"))),
            ("planned_end", summary_value(json_path(ban, "planned_end"))),
            ("end", summary_value(json_path(ban, "end", "reason"))),
            ("relation", summary_value(json_path(ban, "subject_relation"))),
            ("attribution", summary_value(json_path(ban, "attribution", "code"))),
            ("others", summary_value(json_path(ban, "attribution", "other_contributors"))),
            ("subject", str(subject) if isinstance(counts, dict) else SUMMARY_MISSING),
            ("other_accounts", summary_value(json_path(counts, "other_accounts"))),
            ("completeness", summary_value(json_path(ban, "evidence", "completeness"))),
            ("limitations", summary_value(list_field(json_path(ban, "evidence"), "limitations"))),
        ]
        lines.append(f"    ban {summary_value(json_path(ban, 'ban_ref'))} " +
                     " ".join(f"{name}={value}" for name, value in fields))

    return lines


def summarize_event(event: Any) -> str:
    """Render one event of a detail answer, including the stored answered status of its decision."""

    message = json_path(event, "decision", "answered_status_message")
    fields = [
        ("stage", summary_value(json_path(event, "stage"))),
        ("code", summary_value(json_path(event, "code"))),
        ("answered", summary_value(json_path(event, "decision", "answered_status_code"))),
        ("message", json.dumps(message, ensure_ascii=False) if isinstance(message, str) else SUMMARY_MISSING),
        ("transport", summary_value(json_path(event, "context", "transport_status"))),
    ]

    return f"  #{summary_value(json_path(event, 'sequence'))} {summary_value(json_path(event, 'occurred_at'))} " + \
        " ".join(f"{name}={value}" for name, value in fields)


def summarize_history(payload: Any) -> str:
    """Render an attempt search or detail answer compactly: a header line, one line per attempt or server-side
    attempt summary, event lines for a detail answer, and ban-context lines. The JSON output stays the complete
    answer; this local rendering never replaces the server's response_mode."""

    attempts = list_field(payload, "attempts")
    detail = json_path(payload, "attempt")
    if isinstance(detail, dict):
        attempts = [detail]

    lines = [f"result_basis={summary_value(json_path(payload, 'result_basis'))} "
             f"availability={summary_value(json_path(payload, 'history', 'availability'))} "
             f"completion_since={summary_value(json_path(payload, 'history', 'oidc_completion_events_since'))}"]
    for item in attempts:
        lines.append(summarize_attempt(item))
        if isinstance(detail, dict):
            lines.extend(summarize_event(event) for event in list_field(item, "events"))

    lines.extend(summarize_attempt_summary(item) for item in list_field(payload, "attempt_summaries"))
    for context in list_field(payload, "ban_contexts"):
        lines.extend(summarize_ban_context(context))

    return "\n".join(lines)


def add_support_parser(container: Any, name: str, help_text: str) -> argparse.ArgumentParser:
    """Add one support parser whose help epilog documents the shared exit codes."""

    return container.add_parser(name, help=help_text, description=help_text, epilog=SUPPORT_EXIT_HELP,
                                formatter_class=argparse.RawDescriptionHelpFormatter)


def add_history_subject_arguments(parser: argparse.ArgumentParser, *, required: bool) -> None:
    """Add the mutually exclusive login/account subject selector."""

    subject = parser.add_mutually_exclusive_group(required=required)
    subject.add_argument("--login", help="login name as presented by the client")
    subject.add_argument("--account", help="resolved account name")


def add_history_window_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the time window flags; --since and --from/--until are exclusive alternatives."""

    parser.add_argument("--from", dest="window_from", type=rfc3339_timestamp, metavar="RFC3339",
                        help="window start (inclusive)")
    parser.add_argument("--until", dest="window_until", type=rfc3339_timestamp, metavar="RFC3339",
                        help="window end (exclusive)")
    parser.add_argument("--since", type=history_duration, metavar="DURATION",
                        help="window from now minus DURATION until now, for example 30m, 2h or 7d")


def add_history_page_arguments(parser: argparse.ArgumentParser, maximum: int) -> None:
    """Add page size, cursor and bounded page-following flags."""

    parser.add_argument("--limit", type=bounded_int(1, maximum), help=f"page size from 1 to {maximum}")
    parser.add_argument("--cursor", help="next_cursor of a previous page")
    parser.add_argument("--all", dest="all_pages", action="store_true",
                        help=f"follow next_cursor for at most {SUPPORT_MAX_PAGES} pages and merge them")


def add_support_commands(subcommands: Any) -> None:
    """Expose the read-only support history API as a separate, bearer-only command group."""

    support = add_support_parser(subcommands, "support", "read-only authentication and brute-force ban history")
    groups = support.add_subparsers(dest="support_command", required=True)
    attempts = add_support_parser(groups, "attempts", "recorded authentication attempts").add_subparsers(
        dest="attempts_command", required=True)
    search = add_support_parser(attempts, "search", "search the attempts of one login or account")
    add_history_subject_arguments(search, required=True)
    add_history_window_arguments(search)
    search.add_argument("--client-ip", type=checked_text(is_ip_address, "an IPv4 or IPv6 address"),
                        help="client IP address filter")
    search.add_argument("--protocol", help="protocol filter, for example imap")
    search.add_argument("--oidc-client-id", help="OIDC client_id filter")
    search.add_argument("--saml-entity-id", help="SAML service provider entity ID filter")
    search.add_argument("--include-ban-context", action="store_true",
                        help="ask the server to link brute-force rejected attempts to the recorded ban effective at "
                             "that time (ban_contexts)")
    search.add_argument("--response-mode", choices=("detailed", "compact"),
                        help="server-side presentation: detailed (default) attempts or compact attempt_summaries; "
                             "it never changes rights")
    add_history_page_arguments(search, SUPPORT_ATTEMPT_LIMIT)

    detail = add_support_parser(attempts, "detail", "show one attempt by attempt_id")
    detail.add_argument("--attempt-id", required=True, type=checked_text(
        pattern_check(SUPPORT_ATTEMPT_ID), "fl1.<32 lowercase hex> or rq1.<request id>"))
    detail.add_argument("--around", required=True, type=rfc3339_timestamp, metavar="RFC3339",
                        help="any instant of the attempt, for example started_at from a search")
    add_history_subject_arguments(detail, required=False)

    bans = add_support_parser(groups, "bans", "recorded brute-force bans").add_subparsers(
        dest="bans_command", required=True)
    ban_search = add_support_parser(bans, "search", "explain the bans of one IP address or network")
    target = ban_search.add_mutually_exclusive_group(required=True)
    target.add_argument("--ip", type=checked_text(is_ip_address, "an IPv4 or IPv6 address"))
    target.add_argument("--network", type=checked_text(is_cidr_network, "a network in CIDR notation"), metavar="CIDR")
    add_history_window_arguments(ban_search)
    ban_search.add_argument("--ban-ref", type=checked_text(pattern_check(SUPPORT_BAN_REF), "32 lowercase hex characters"))
    add_history_subject_arguments(ban_search, required=False)
    add_history_page_arguments(ban_search, SUPPORT_BAN_LIMIT)

    for parser in (search, detail):
        parser.add_argument("--summary", action="store_true",
                            help="print one compact line per attempt (and per event for detail) instead of JSON; "
                                 "fields an older answer lacks print as '-'")

    for parser, query in ((search, ATTEMPTS_SEARCH), (detail, ATTEMPT_DETAIL), (ban_search, BANS_SEARCH)):
        parser.add_argument("--audit-reference", help="ticket or case reference recorded in the server audit log",
                            type=checked_text(pattern_check(SUPPORT_AUDIT_REFERENCE), "1 to 64 of [A-Za-z0-9._:/-]"))
        parser.set_defaults(func=support_history, history_query=query)


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse command tree."""

    parser = argparse.ArgumentParser(description="Nauthilus REST backchannel client", allow_abbrev=False)
    parser.add_argument("--env-file", help="env-style config file; defaults to NAUTHILUS_ENV_FILE")
    parser.add_argument("--url", help="Nauthilus base URL")
    parser.add_argument("--token-url", help="OIDC token endpoint URL")
    parser.add_argument("--client-id", help="OIDC client ID")
    parser.add_argument("--client-secret", help="OIDC client secret")
    parser.add_argument("--client-secret-file", help="file containing OIDC client secret")
    parser.add_argument("--client-auth-method", choices=("basic", "post"), help="OIDC client auth method")
    parser.add_argument("--scopes", help="space-separated OIDC scopes")
    parser.add_argument("--bearer-token", help="pre-issued bearer token")
    parser.add_argument("--bearer-token-file", help="file containing pre-issued bearer token")
    parser.add_argument("--basic-user", help="backchannel Basic Auth username")
    parser.add_argument("--basic-password", help="backchannel Basic Auth password")
    parser.add_argument("--basic-password-file", help="file containing backchannel Basic Auth password")
    parser.add_argument("--token-cache", help="token cache path; use 'off' to disable")
    parser.add_argument("--timeout", help="HTTP timeout in seconds")
    parser.add_argument("--insecure", action="store_true", help="disable TLS verification")
    parser.add_argument("--resolve", action="append", help="connect override in host:port:address form")
    parser.add_argument("--output", choices=("pretty", "json", "body", "headers"), default="pretty")

    subcommands = parser.add_subparsers(dest="command", required=True)

    add_reputation_commands(subcommands)
    add_support_commands(subcommands)
    add_config_commands(subcommands)

    token = subcommands.add_parser("token", help="token cache helpers")
    token_sub = token.add_subparsers(dest="token_command", required=True)
    token_sub.add_parser("status", help="show token cache metadata").set_defaults(func=token_status, local_object=True)
    token_sub.add_parser("clear", help="delete cached token").set_defaults(func=token_clear, local_object=True)

    openapi = subcommands.add_parser("openapi", help="OpenAPI document")
    openapi.add_argument("format", choices=("json", "yaml"), nargs="?", default="json")
    openapi.set_defaults(func=openapi_fetch)

    cache = subcommands.add_parser("cache", help="cache management")
    cache_sub = cache.add_subparsers(dest="cache_command", required=True)
    cache_flush_parser = cache_sub.add_parser("flush", help="flush one user")
    cache_flush_parser.add_argument("user")
    cache_flush_parser.add_argument("--async", dest="async_mode", action="store_true", help="enqueue async flush")
    cache_flush_parser.add_argument(TENANT_OPTION, help=TENANT_FLUSH_HELP)
    add_wait_args(cache_flush_parser)
    cache_flush_parser.set_defaults(func=cache_flush)

    cache_file_parser = cache_sub.add_parser("flush-file", help="flush users listed in a file or stdin")
    cache_file_parser.add_argument("file", help="file path or '-' for stdin")
    cache_file_parser.add_argument("--async", dest="async_mode", action="store_true", help="enqueue async flushes")
    cache_file_parser.add_argument(TENANT_OPTION, help=TENANT_FLUSH_HELP)
    cache_file_parser.add_argument("--continue-on-error", action="store_true", help="continue after per-user failures")
    cache_file_parser.add_argument("--summary-only", action="store_true", help="omit per-user removed key lists")
    cache_file_parser.add_argument("--live", action="store_true", help="print per-user progress to stderr")
    cache_file_parser.add_argument(
        "--pending-ok",
        action="store_true",
        help="with --async --wait, keep unfinished jobs as PENDING instead of TIMEOUT",
    )
    add_wait_args(cache_file_parser)
    cache_file_parser.set_defaults(func=cache_flush_file, local_object=True)

    brute = subcommands.add_parser("bruteforce", help="brute-force state management")
    brute_sub = brute.add_subparsers(dest="bruteforce_command", required=True)
    brute_list = brute_sub.add_parser("list", help="list bans and blocked accounts")
    brute_list.add_argument("--account", action="append", help="account filter; repeatable")
    brute_list.add_argument("--ip", action="append", help="IP filter; repeatable")
    brute_list.add_argument(TENANT_OPTION, help="show only the password-history addresses of one tenant")
    brute_list.add_argument("--limit", type=int, default=100, help="page size (default: 100); inspect page.has_more")
    brute_list.add_argument("--offset", type=int)
    brute_list.add_argument(
        "--via-mapping", action="store_true",
        help="also check the accounts Nauthilus stored for each --account login name (needs a server with "
             "account_resolution support); per-name results go to stderr")
    brute_list.set_defaults(func=bruteforce_list)

    brute_flush = brute_sub.add_parser("flush", help="flush one brute-force rule")
    brute_flush.add_argument("--ip", required=True, help="IP address")
    brute_flush.add_argument("--rule", required=True, help="rule name")
    brute_flush.add_argument("--protocol", help="optional protocol")
    brute_flush.add_argument("--oidc-cid", help="optional OIDC client ID")
    brute_flush.add_argument("--async", dest="async_mode", action="store_true", help="enqueue async flush")
    add_wait_args(brute_flush)
    brute_flush.set_defaults(func=bruteforce_flush)

    async_parser = subcommands.add_parser("async", help="async jobs")
    async_sub = async_parser.add_subparsers(dest="async_command", required=True)
    async_status_parser = async_sub.add_parser("status", help="show job status")
    async_status_parser.add_argument("job_id")
    async_status_parser.set_defaults(func=async_status)
    async_wait = async_sub.add_parser("wait", help="wait for job completion")
    async_wait.add_argument("job_id")
    add_wait_args(async_wait, include_switch=False)
    async_wait.set_defaults(func=lambda client, args: wait_for_result(client, args.job_id, args))

    oidc = subcommands.add_parser("oidc", help="OIDC sessions and client helpers")
    oidc_sub = oidc.add_subparsers(dest="oidc_command", required=True)
    add_oidc_client_commands(oidc_sub)
    sessions = oidc_sub.add_parser("sessions", help="OIDC sessions")
    sessions_sub = sessions.add_subparsers(dest="sessions_command", required=True)
    sessions_list = sessions_sub.add_parser("list", help="list sessions for a user")
    sessions_list.add_argument("user_id")
    sessions_list.add_argument(TENANT_OPTION, help="list only the sessions of one tenant (default: every tenant)")
    sessions_list.set_defaults(func=oidc_sessions_list)
    sessions_delete = sessions_sub.add_parser("delete", help="delete sessions for a user")
    sessions_delete.add_argument("user_id")
    sessions_delete.add_argument("--token", help="delete only this access token/session key")
    sessions_delete.add_argument(TENANT_OPTION, help="delete only in one tenant (default: every tenant)")
    sessions_delete.set_defaults(func=oidc_sessions_delete)

    add_saml_commands(subcommands)
    add_list_commands(subcommands)
    add_mfa_commands(subcommands)

    auth = subcommands.add_parser("auth", help="auth endpoint helpers")
    auth_sub = auth.add_subparsers(dest="auth_command", required=True)
    auth_json_parser = auth_sub.add_parser("json", help="call /api/v1/auth/json")
    auth_json_parser.add_argument("--mode", choices=("no-auth", "list-accounts"))
    auth_json_parser.add_argument("--user")
    auth_json_parser.add_argument("--password")
    auth_json_parser.add_argument("--password-file")
    auth_json_parser.add_argument("--ask-pass", action="store_true")
    auth_json_parser.add_argument("--client-ip")
    auth_json_parser.add_argument("--client-port")
    auth_json_parser.add_argument("--protocol", default="imap")
    auth_json_parser.add_argument("--method", default="plain")
    auth_json_parser.add_argument("--auth-login-attempt", type=int)
    auth_json_parser.add_argument("--no-cache", action="store_true", help="send cache=0")
    auth_json_parser.add_argument("--no-memory", action="store_true", help="send in-memory=0")
    auth_json_parser.set_defaults(func=auth_json)

    raw = subcommands.add_parser("raw", help="send an arbitrary management request")
    raw.add_argument("method")
    raw.add_argument("path", help="absolute URL or API path")
    raw.add_argument("--data", help="JSON body")
    raw.add_argument("--data-file", help="file containing JSON body or '-' for stdin")
    raw.add_argument("--query", action="append", help="query key=value; repeatable")
    raw.add_argument("--header", action="append", help="header key=value; repeatable")
    raw.add_argument("--no-auth", action="store_true", help="do not attach Authorization")
    raw.set_defaults(func=raw_request)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Program entrypoint."""

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        # An offline command neither reads the management configuration nor gets a client.
        client = None if getattr(args, "offline", False) else NauthilusClient(build_config(args))
        outcome = args.func(client, args)
        if not isinstance(outcome, CommandOutcome):
            outcome = CommandOutcome(outcome)

        if outcome.text is not None:
            print(outcome.text)
        elif getattr(args, "local_object", False):
            print_object(outcome.result, args)
            if getattr(args, "fail_on_entry_errors", False) and outcome.result.get("failed"):
                return EXIT_FAILURE
        else:
            print_response(outcome.result, args)

        for note in outcome.notes:
            print(note, file=sys.stderr)

        return outcome.exit_code
    except (ClientError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code if isinstance(exc, ClientError) else EXIT_FAILURE
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED


def exit_process(status: int) -> None:
    """End the process with the status of main. After an interrupt the process dies by the signal instead, as an
    interrupted program does, so that a shell loop around the client stops with it."""

    if status == EXIT_INTERRUPTED:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGINT)

    raise SystemExit(status)


if __name__ == "__main__":
    exit_process(main())
