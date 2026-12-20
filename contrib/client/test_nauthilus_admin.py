"""Hermetic command-to-HTTP contracts for the standalone admin client."""

import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import urllib.parse
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("nauthilus_admin", Path(__file__).with_name("nauthilus-admin.py"))
ADMIN = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ADMIN
SPEC.loader.exec_module(ADMIN)

CONVERTER_SPEC = importlib.util.spec_from_file_location(
    "static_conversion", Path(__file__).resolve().parents[2] / "scripts" / "convert-static-reputation.py")
CONVERTER = importlib.util.module_from_spec(CONVERTER_SPEC)
CONVERTER_SPEC.loader.exec_module(CONVERTER)

NOW = 1_800_000_000


def setUpModule():
    """Keep the caller's NAUTHILUS_* settings out of every test: the client takes its defaults from them, so a
    shell that is set up for a real server would otherwise change URLs, credentials and output formats."""
    scrubbed = {key: value for key, value in ADMIN.os.environ.items() if not key.startswith("NAUTHILUS_")}
    environment = patch.dict(ADMIN.os.environ, scrubbed, clear=True)
    environment.start()
    unittest.addModuleCleanup(environment.stop)


@contextlib.contextmanager
def hermetic_main(environment=None, **send):
    """Give main the given NAUTHILUS_* values and no others (see setUpModule), a mocked HTTP boundary configured by
    the keyword arguments, and captured output streams; yields stdout, stderr and the HTTP mock."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with patch.dict(ADMIN.os.environ, environment or {}), \
            patch.object(ADMIN.NauthilusClient, "_send", **send) as http, \
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        yield stdout, stderr, http


def help_output(test: unittest.TestCase, argv) -> str:
    """Return the help text of a command, which must exit with status 0."""
    stdout = io.StringIO()
    with test.assertRaises(SystemExit) as raised, contextlib.redirect_stdout(stdout):
        ADMIN.main(argv)
    test.assertEqual(raised.exception.code, 0)
    return stdout.getvalue()


class ManagementClientTest(unittest.TestCase):
    """Keep operator lookups bounded and resolve overrides usable."""

    def test_global_token_options_leave_subcommand_flags_intact(self):
        """Keep global option prefixes from consuming subcommand flags."""
        parser = ADMIN.build_parser()
        base = ["--token-url", "https://example.org/token", "--token-cache", "off"]
        rollback = parser.parse_args([*base, "lists", "rollback", "vip", "--to", "5"])
        self.assertEqual((rollback.token_url, rollback.token_cache, rollback.to), (base[1], "off", 5))
        session = parser.parse_args([*base, "oidc", "sessions", "delete", "alice", "--token", "id"])
        self.assertEqual(session.token, "id")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["--token-cach", "off", "token", "status"])

    def test_bruteforce_list_defaults_to_bounded_pages(self):
        for filters, method, body in [([], "GET", None), (["--ip", "192.0.2.8"], "POST", {"ip_addresses": ["192.0.2.8"]}), (["--account", "alice"], "POST", {"accounts": ["alice"]})]:
            with self.subTest(filters=filters):
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", "bruteforce", "list", *filters])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                response = ADMIN.Response(200, "OK", {}, b"{}", {})
                with patch.object(client, "_send", return_value=response) as send:
                    args.func(client, args)
                self.assertEqual(send.call_args.args, (method, ADMIN.DEFAULT_URL + "/api/v1/bruteforce/list?limit=100"))
                data = send.call_args.kwargs["body"]
                self.assertEqual(json.loads(data) if data else None, body)

    def test_tenant_option_reaches_cache_flush_and_list_bodies(self):
        cases = [
            (["cache", "flush", "alice", "--tenant", "acme"], "DELETE", "/api/v1/cache/flush", {"user": "alice", "tenant": "acme"}),
            (["cache", "flush", "alice"], "DELETE", "/api/v1/cache/flush", {"user": "alice"}),
            (["bruteforce", "list", "--tenant", "acme"], "POST", "/api/v1/bruteforce/list?limit=100", {"tenant": "acme"}),
        ]
        for argv, method, path, body in cases:
            with self.subTest(argv=argv):
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", *argv])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                with patch.object(client, "_send", return_value=ADMIN.Response(200, "OK", {}, b"{}", {})) as send:
                    args.func(client, args)
                self.assertEqual(send.call_args.args, (method, ADMIN.DEFAULT_URL + path))
                self.assertEqual(json.loads(send.call_args.kwargs["body"]), body)

    def test_tenant_option_reaches_oidc_session_queries(self):
        sessions = ADMIN.DEFAULT_URL + "/api/v1/oidc/sessions/alice"
        cases = [
            (["oidc", "sessions", "list", "alice", "--tenant", "acme"], "GET", sessions + "?tenant=acme"),
            (["oidc", "sessions", "list", "alice"], "GET", sessions),
            (["oidc", "sessions", "delete", "alice", "--tenant", "acme"], "DELETE", sessions + "?tenant=acme"),
            (["oidc", "sessions", "delete", "alice", "--token", "id", "--tenant", "acme"], "DELETE", sessions + "/id?tenant=acme"),
        ]
        for argv, method, url in cases:
            with self.subTest(argv=argv):
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", *argv])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                with patch.object(client, "_send", return_value=ADMIN.Response(200, "OK", {}, b"{}", {})) as send:
                    args.func(client, args)
                self.assertEqual(send.call_args.args, (method, url))

    def test_webauthn_device_commands_send_the_identity_in_the_body(self):
        devices = "/api/v1/mfa-backchannel/webauthn/devices"
        cases = [
            (["mfa", "webauthn", "list", "alice"], "POST", devices + "/list", {"username": "alice"}),
            (["mfa", "webauthn", "list", "alice", "--backend", "ldap", "--backend-name", "corp"], "POST",
             devices + "/list", {"username": "alice", "backend": "ldap", "backend_name": "corp"}),
            (["mfa", "webauthn", "delete", "alice", "--device-id", "AQ"], "DELETE", devices,
             {"username": "alice", "device_id": "AQ"}),
            (["mfa", "webauthn", "delete", "alice", "--all"], "DELETE", devices, {"username": "alice", "all": True}),
        ]
        for argv, method, path, body in cases:
            with self.subTest(argv=argv):
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", *argv])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                with patch.object(client, "_send", return_value=ADMIN.Response(200, "OK", {}, b"{}", {})) as send:
                    args.func(client, args)
                self.assertEqual(send.call_args.args, (method, ADMIN.DEFAULT_URL + path))
                self.assertEqual(json.loads(send.call_args.kwargs["body"]), body)

    def test_webauthn_device_commands_name_the_tenant_in_the_header(self):
        for argv, want in [(["mfa", "webauthn", "list", "alice", "--tenant", "acme"], "acme"), (["mfa", "webauthn", "list", "alice"], None)]:
            with self.subTest(argv=argv):
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", *argv])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                with patch.object(client, "_send", return_value=ADMIN.Response(200, "OK", {}, b"{}", {})) as send:
                    args.func(client, args)
                self.assertEqual(send.call_args.kwargs["headers"].get(ADMIN.TENANT_HEADER), want)
                self.assertNotIn("tenant", json.loads(send.call_args.kwargs["body"]))

    def test_webauthn_device_delete_requires_exactly_one_selection(self):
        for selection in ([], ["--device-id", "AQ", "--all"]):
            with self.subTest(selection=selection), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    ADMIN.build_parser().parse_args(["mfa", "webauthn", "delete", "alice", *selection])

    def test_bruteforce_explicit_page_is_preserved(self):
        args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", "bruteforce", "list", "--limit", "20", "--offset", "40"])
        client = ADMIN.NauthilusClient(ADMIN.build_config(args))
        with patch.object(client, "_send", return_value=ADMIN.Response(200, "OK", {}, b"{}", {})) as send:
            args.func(client, args)
        self.assertEqual(send.call_args.args, ("GET", ADMIN.DEFAULT_URL + "/api/v1/bruteforce/list?limit=20&offset=40"))

    def test_resolve_precedence_and_repeated_cli_values(self):
        with tempfile.TemporaryDirectory() as directory:
            env_file = Path(directory) / "client.env"
            env_file.write_text("NAUTHILUS_RESOLVE=login.example:443:192.0.2.1\n")
            base = ["--env-file", str(env_file)]
            with patch.dict(ADMIN.os.environ, {}, clear=True):
                for cli, expected in [([], ["192.0.2.1"]), (["--resolve", "login.example:443:192.0.2.3", "--resolve", "other.example:443:192.0.2.4"], ["192.0.2.3", "192.0.2.4"])]:
                    args = ADMIN.build_parser().parse_args([*base, *cli, "bruteforce", "list"])
                    self.assertEqual([item.address for item in ADMIN.build_config(args).resolve], expected)
                with patch.dict(ADMIN.os.environ, {"NAUTHILUS_RESOLVE": "login.example:443:192.0.2.2,other.example:443:192.0.2.5"}):
                    args = ADMIN.build_parser().parse_args([*base, "bruteforce", "list"])
                    self.assertEqual([item.address for item in ADMIN.build_config(args).resolve], ["192.0.2.2", "192.0.2.5"])
                    args = ADMIN.build_parser().parse_args([*base, "--resolve", "login.example:443:192.0.2.3", "bruteforce", "list"])
                    self.assertEqual([item.address for item in ADMIN.build_config(args).resolve], ["192.0.2.3"])


def list_payload(account_section: dict) -> bytes:
    """Build a brute-force list envelope with an empty IP section."""
    return json.dumps({"object": "bruteforce", "operation": "list", "result": [{"entries": []}, account_section]}).encode()


def json_response(status: int, body: bytes) -> "ADMIN.Response":
    """Wrap a JSON body as a decoded client response."""
    headers = {"content-type": "application/json"}
    return ADMIN.Response(status, "OK" if status < 400 else "Error", headers, body, ADMIN.parse_response_body(headers, body))


MAPPED_SECTION = {
    "accounts": {"alice": ["2001:db8::1"]}, "error": None, "account_resolution": "account_mapping",
    "resolutions": [
        {"input": "alice@example.test", "status": "mapped", "source": "account_mapping", "accounts": ["alice"],
         "checked": ["alice@example.test", "alice"], "matched": ["alice"], "literal_match": False},
        {"input": "shared@example.test", "status": "ambiguous", "source": "account_mapping", "accounts": ["alice", "bob"],
         "checked": ["shared@example.test", "alice", "bob"], "matched": ["alice"], "literal_match": False},
        {"input": "Nobody@example.test", "status": "unmapped", "source": "account_mapping", "accounts": [],
         "checked": ["Nobody@example.test"], "matched": [], "literal_match": False},
    ],
}


class AccountResolutionClientTest(unittest.TestCase):
    """Keep alias resolution explicit, honest about undecided names, and compatible with older servers."""

    def run_list(self, response: "ADMIN.Response", *extra: str) -> tuple[int, str, str, object]:
        argv = ["--bearer-token", "synthetic", "--output", "json", "bruteforce", "list", "--account", "alice@example.test", *extra]
        with hermetic_main(return_value=response) as (stdout, stderr, send):
            code = ADMIN.main(argv)
        return code, stdout.getvalue(), stderr.getvalue(), send

    def test_via_mapping_sends_explicit_mode_and_reports_each_name(self):
        code, stdout, stderr, send = self.run_list(json_response(200, list_payload(MAPPED_SECTION)), "--via-mapping")
        self.assertEqual(code, 0)
        self.assertEqual(send.call_args.args, ("POST", ADMIN.DEFAULT_URL + "/api/v1/bruteforce/list?limit=100"))
        self.assertEqual(json.loads(send.call_args.kwargs["body"]),
                         {"accounts": ["alice@example.test"], "account_resolution": "account_mapping"})
        self.assertEqual(json.loads(stdout)["result"][1]["accounts"], {"alice": ["2001:db8::1"]})
        self.assertIn("alice@example.test: state found for alice; stored mapping -> alice", stderr)
        self.assertIn("AMBIGUOUS mapping to alice, bob", stderr)
        self.assertIn("Nobody@example.test: no brute-force state found; no stored mapping", stderr)

    def test_without_via_mapping_the_literal_contract_is_unchanged(self):
        code, _, stderr, send = self.run_list(json_response(200, list_payload({"accounts": {}, "error": None})))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(send.call_args.kwargs["body"]), {"accounts": ["alice@example.test"]})
        self.assertEqual(stderr, "")

    def test_older_server_that_ignores_the_mode_is_not_an_all_clear(self):
        code, stdout, stderr, _ = self.run_list(json_response(200, list_payload({"accounts": {}, "error": None})), "--via-mapping")
        self.assertEqual(code, 1)
        self.assertIn("server ignored account_resolution", stderr)
        self.assertIn("only the literal names were checked", stderr)
        self.assertEqual(json.loads(stdout)["result"][1]["accounts"], {})

    def test_older_server_with_request_validation_gets_a_hint(self):
        response = json_response(400, b'{"error":"request contract validation failed"}')
        code, _, stderr, _ = self.run_list(response, "--via-mapping")
        self.assertEqual(code, 1)
        self.assertIn("if this is an older server, it rejects account_resolution", stderr)

    def test_current_server_validation_error_is_shown_without_old_server_hint(self):
        response = json_response(400, b'{"errors":[{"field":"account_resolution","message":"accepts at most 100 distinct accounts"}]}')
        code, _, stderr, _ = self.run_list(response, "--via-mapping")
        self.assertEqual(code, 1)
        self.assertIn("accepts at most 100", stderr)
        self.assertNotIn("older server", stderr)

    def test_undecided_names_from_a_failed_listing_are_rendered(self):
        section = {"accounts": {}, "error": "account mapping lookup failed", "account_resolution": "account_mapping",
                   "resolutions": [{"input": "alice@example.test", "status": "error", "source": "account_mapping",
                                    "accounts": [], "checked": ["alice@example.test"], "matched": [],
                                    "literal_match": False, "error": "context deadline exceeded"}]}
        code, stdout, stderr, _ = self.run_list(json_response(500, list_payload(section)), "--via-mapping")
        self.assertEqual(code, 1)
        self.assertIn("alice@example.test: UNDECIDED, account mapping could not be read: context deadline exceeded", stderr)
        self.assertIn("listing is incomplete (HTTP 500)", stderr)
        self.assertEqual(json.loads(stdout)["result"][1]["resolutions"][0]["status"], "error")

    def test_successful_response_with_undecided_or_missing_names_is_not_an_all_clear(self):
        undecided = dict(MAPPED_SECTION, resolutions=[dict(MAPPED_SECTION["resolutions"][0], status="error", error="x")])
        code, stdout, stderr, _ = self.run_list(json_response(200, list_payload(undecided)), "--via-mapping")
        self.assertEqual(code, 1)
        self.assertIn("undecided names despite a successful response: alice@example.test", stderr)
        self.assertTrue(stdout)
        missing = dict(MAPPED_SECTION, resolutions=[MAPPED_SECTION["resolutions"][1]])
        code, _, stderr, _ = self.run_list(json_response(200, list_payload(missing)), "--via-mapping")
        self.assertEqual(code, 1)
        self.assertIn("server reported no resolution for: alice@example.test", stderr)
        odd = dict(MAPPED_SECTION, resolutions=[dict(MAPPED_SECTION["resolutions"][0], accounts=[])])
        code, _, stderr, _ = self.run_list(json_response(200, list_payload(odd)), "--via-mapping")
        self.assertEqual(code, 0)
        self.assertIn("alice@example.test: state found for alice", stderr)

    def test_via_mapping_requires_accounts_and_keeps_global_resolve_override(self):
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(ADMIN.main(["--bearer-token", "synthetic", "bruteforce", "list", "--via-mapping"]), 1)
        self.assertIn("--via-mapping requires at least one --account", stderr.getvalue())
        args = ADMIN.build_parser().parse_args(
            ["--resolve", "login.example:443:192.0.2.3", "bruteforce", "list", "--account", "a", "--via-mapping"])
        self.assertEqual(args.resolve, ["login.example:443:192.0.2.3"])
        self.assertTrue(args.via_mapping)


class ReputationClientTest(unittest.TestCase):
    """Exercise the real parser, bearer selection and JSON HTTP boundary."""

    def test_reputation_operations_use_exact_authenticated_body_contracts(self):
        """Keep subjects out of URLs and preserve explicit TTL and audit fields."""
        cases = [
            (["lookup", "dns_domain", "example.test"], "POST", "lookup", {"kind": "dns_domain", "subject": "example.test"}),
            (["lookup", "ip", "192.0.2.8"], "POST", "lookup", {"kind": "ip", "subject": "192.0.2.8"}),
            (["override", "put", "ip", "192.0.2.8", "--band", "blocked", "--ttl-seconds", "0", "--reason", "incident", "--origin", "operator", "--audit-id", "ticket"], "PUT", "override", {"kind":"ip","subject":"192.0.2.8","band":"blocked","ttl_seconds":0,"reason":"incident","origin":"operator","audit_id":"ticket","slot":"active"}),
            (["override", "delete", "ip", "192.0.2.8", "--previous-audit", "ticket", "--reason", "resolved", "--origin", "operator", "--audit-id", "next"], "DELETE", "override", {"kind":"ip","subject":"192.0.2.8","previous_audit":"ticket","reason":"resolved","origin":"operator","audit_id":"next","slot":"active"}),
            (["allocation", "status"], "POST", "allocation", {"action":"status"}),
            (["allocation", "drain", "--reason", "key_rotation", "--origin", "operator", "--audit-id", "rotation"], "POST", "allocation", {"action":"drain","reason":"key_rotation","origin":"operator","audit_id":"rotation"}),
        ]
        for command, method, path, body in cases:
            with self.subTest(command=command):
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", "reputation", *command])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                response = ADMIN.Response(200, "OK", {}, b"{}", {})
                with patch.object(client, "_send", return_value=response) as send:
                    self.assertIs(args.func(client, args), response)
                positional, keyword = send.call_args
                self.assertEqual(positional, (method, ADMIN.DEFAULT_URL + "/api/v1/custom/reputation/" + path))
                self.assertEqual(json.loads(keyword["body"]), body)
                self.assertEqual(keyword["headers"]["Authorization"], "Bearer synthetic")
                self.assertNotIn("creator", body)

    def test_definite_http_conflict_remains_visible(self):
        """An acknowledged revision conflict must not become an unknown transport outcome."""
        args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", "reputation", "allocation", "drain", "--reason", "key_rotation", "--origin", "operator", "--audit-id", "rotation"])
        client = ADMIN.NauthilusClient(ADMIN.build_config(args))
        response = ADMIN.Response(409, "Conflict", {}, b'{}', {"error":"Conflict"})
        with patch.object(client, "_send", return_value=response):
            with self.assertRaisesRegex(ADMIN.ClientError, "HTTP 409"):
                args.func(client, args)

    def test_subject_files_never_truncate_or_exceed_utf8_limit(self):
        """Reject oversized exact inputs before requesting any token or remote state."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "subject"
            for text in ("a" * 512 + "\n" + "suffix", "é" * 300):
                path.write_text(text)
                args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", "reputation", "lookup", "account", "--subject-file", str(path)])
                client = ADMIN.NauthilusClient(ADMIN.build_config(args))
                with patch.object(client, "_send") as send:
                    with self.assertRaises(ADMIN.ClientError):
                        args.func(client, args)
                    send.assert_not_called()

    def test_mutation_unknown_outcome_is_not_retried(self):
        """Transport uncertainty must remain visible and never repeat a mutation."""
        args = ADMIN.build_parser().parse_args(["--bearer-token", "synthetic", "reputation", "allocation", "drain", "--reason", "key_rotation", "--origin", "operator", "--audit-id", "rotation"])
        client = ADMIN.NauthilusClient(ADMIN.build_config(args))
        with patch.object(client, "_send", side_effect=TimeoutError("timeout")) as send:
            with self.assertRaisesRegex(ADMIN.ClientError, "outcome may be unknown"):
                args.func(client, args)
            self.assertEqual(send.call_count, 1)


class ReputationImportTest(unittest.TestCase):
    """Apply converter artifacts through the real CLI entrypoint and a mocked HTTP boundary."""

    @staticmethod
    def artifact(expiries):
        """Convert a synthetic snapshot and assign one absolute expiry per sorted override entry."""
        snapshot = {"domains": [{"domain": "a.example", "reputation": "blocked"}, {"domain": "b.example", "reputation": "neutral"}],
                    "client_networks": [{"cidr": "192.0.2.16/28", "reputation": "trusted"}]}
        result = CONVERTER.convert(snapshot, "converter-operator", "audit")
        for entry, expires_at in zip(result["overrides"], expiries):
            entry["expires_at"] = expires_at
        return result

    def run_import(self, artifact, *, times, send_effect=None, extra=()):
        """Run the import command and return exit code, stdout, stderr and the HTTP mock."""
        ok = ADMIN.Response(200, "OK", {}, b"{}", {})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact.json"
            path.write_text(artifact if isinstance(artifact, str) else json.dumps(artifact))
            with hermetic_main(side_effect=send_effect, return_value=ok) as (stdout, stderr, send), \
                    patch.object(ADMIN.time, "time", side_effect=times):
                code = ADMIN.main(["--bearer-token", "synthetic", "--output", "json", "reputation", "override", "import",
                                   str(path), *extra])
        return code, stdout.getvalue(), stderr.getvalue(), send

    def test_entries_are_applied_in_order_with_ttl_computed_per_request(self):
        """Each request derives ttl_seconds from its own clock read; zero expiry stays non-expiring."""
        code, stdout, stderr, send = self.run_import(self.artifact([NOW + 3600, 0, NOW + 3600]),
                                                     times=[NOW, NOW + 10, NOW + 20, NOW + 29.5])
        self.assertEqual(code, 0)
        bodies = [json.loads(call.kwargs["body"]) for call in send.call_args_list]
        self.assertEqual([body["subject"] for body in bodies], ["a.example", "b.example", "192.0.2.16/28"])
        self.assertEqual([body["ttl_seconds"] for body in bodies], [3590, 0, 3570])
        self.assertEqual(bodies[0], {"kind": "dns_domain", "subject": "a.example", "band": "blocked", "reason": "static.classification",
                                     "origin": "cutover.static_reputation_v4", "audit_id": bodies[0]["audit_id"], "slot": "active", "ttl_seconds": 3590})
        for call in send.call_args_list:
            self.assertEqual(call.args, ("PUT", ADMIN.DEFAULT_URL + "/api/v1/custom/reputation/override"))
            self.assertEqual(call.kwargs["headers"]["Authorization"], "Bearer synthetic")
            self.assertNotIn("creator", json.loads(call.kwargs["body"]))
        self.assertIn("'converter-operator' is ignored", stderr)
        self.assertEqual(json.loads(stdout)["applied"], 3)

    def test_expired_entries_are_skipped_and_never_sent_as_non_expiring(self):
        """An expiry at or before the current second is reported instead of becoming ttl_seconds 0."""
        code, stdout, stderr, send = self.run_import(self.artifact([NOW, NOW - 5, NOW + 60]),
                                                     times=[NOW - 0.5, NOW - 0.5, NOW - 0.5, NOW - 0.5])
        self.assertEqual(code, 0)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(json.loads(send.call_args.kwargs["body"])["ttl_seconds"], 60)
        summary = json.loads(stdout)
        self.assertEqual((summary["applied"], summary["skipped_expired"]), (1, 2))
        self.assertEqual(stderr.count("skipped-expired kind=dns_domain"), 2)

    def test_invalid_artifacts_are_rejected_before_any_request(self):
        """Schema or entry problems abort the whole import and name the offending entries."""
        valid = self.artifact([0, 0, 0])

        def mutated(change):
            result = json.loads(json.dumps(valid))
            change(result)
            return result

        cases = {
            "schema": mutated(lambda a: a.update(schema="reputation-static-import.v2")),
            "top-level field": mutated(lambda a: a.update(unexpected=True)),
            "overrides type": mutated(lambda a: a.update(overrides={})),
            "missing field": mutated(lambda a: a["overrides"][1].pop("band")),
            "unknown field": mutated(lambda a: a["overrides"][1].update(ttl_seconds=0)),
            "band": mutated(lambda a: a["overrides"][1].update(band="unknown")),
            "kind": mutated(lambda a: a["overrides"][1].update(kind="cidr")),
            "reason": mutated(lambda a: a["overrides"][1].update(reason="Static")),
            "expires_at type": mutated(lambda a: a["overrides"][1].update(expires_at="2030-01-01T00:00:00Z")),
            "expires_at bool": mutated(lambda a: a["overrides"][1].update(expires_at=True)),
            "expires_at range": mutated(lambda a: a["overrides"][1].update(expires_at=NOW + 2 * 31536000)),
            "duplicate subject": mutated(lambda a: a["overrides"][1].update(subject="a.example")),
            "duplicate key": json.dumps(valid)[:-1] + ', "schema": "reputation-static-import.v1"}',
            "not json": "{",
        }
        for name, artifact in cases.items():
            with self.subTest(name):
                code, stdout, stderr, send = self.run_import(artifact, times=[NOW])
                self.assertEqual(code, 1)
                self.assertEqual(stdout, "")
                self.assertIn("error:", stderr)
                send.assert_not_called()
                if isinstance(artifact, dict) and isinstance(artifact["overrides"], list) and name != "schema" and name != "top-level field":
                    self.assertIn("overrides[1]", stderr)

    def test_failure_stops_the_batch_without_retry_and_exits_non_zero(self):
        """An uncertain mutation is attempted once and the remaining entries are not sent."""
        ok = ADMIN.Response(200, "OK", {}, b"{}", {})
        code, stdout, stderr, send = self.run_import(self.artifact([0, 0, 0]), times=[NOW] * 4,
                                                     send_effect=[ok, TimeoutError("timeout"), ok])
        self.assertEqual(code, 1)
        self.assertEqual(send.call_count, 2)
        summary = json.loads(stdout)
        self.assertEqual([result["status"] for result in summary["results"]], ["applied", "failed", "not-attempted"])
        self.assertIn("outcome may be unknown", summary["results"][1]["error"])
        self.assertIn("failed kind=dns_domain subject=b.example", stderr)

    def test_continue_on_error_reports_each_failure_and_exits_non_zero(self):
        """A definite conflict is reported once and later independent entries are still applied."""
        ok = ADMIN.Response(200, "OK", {}, b"{}", {})
        conflict = ADMIN.Response(409, "Conflict", {}, b"{}", {"error": "Conflict"})
        code, stdout, _stderr, send = self.run_import(self.artifact([0, 0, 0]), times=[NOW] * 4,
                                                      send_effect=[conflict, ok, ok], extra=["--continue-on-error"])
        self.assertEqual(code, 1)
        self.assertEqual(send.call_count, 3)
        summary = json.loads(stdout)
        self.assertEqual([result["status"] for result in summary["results"]], ["failed", "applied", "applied"])
        self.assertIn("HTTP 409", summary["results"][0]["error"])


ATTEMPT_ID = "fl1." + "a" * 32
BAN_REF = "0123456789abcdef" * 2


def history_response(availability: str = "available", conditions: tuple = (), **fields) -> "ADMIN.Response":
    """Build a processed support history answer with a no-store JSON response."""
    payload = {"schema_version": "1", "queried_at": "2027-01-15T08:00:00Z", "result_basis": "matches_found",
               "history": {"availability": availability, "conditions": list(conditions),
                           "delivery_completeness": "not_guaranteed"}, **fields}
    headers = {"content-type": "application/json", "cache-control": "no-store"}
    body = json.dumps(payload).encode()
    return ADMIN.Response(200, "OK", headers, body, ADMIN.parse_response_body(headers, body))


def history_error(status: int, code: str) -> "ADMIN.Response":
    """Build a support history error envelope."""
    return json_response(status, json.dumps({"schema_version": "1", "error": {"code": code, "message": "synthetic"}}).encode())


def attempt(attempt_id: str) -> dict:
    """Build one recorded attempt whose historical outcome is a failed login."""
    return {"attempt_id": attempt_id, "started_at": "2027-01-15T07:59:58Z", "outcome": "failure"}


class SupportHistoryClientTest(unittest.TestCase):
    """Keep support history queries body-only, bounded and honest about incomplete history."""

    def run_support(self, *argv, responses=(), base=("--bearer-token", "synthetic"), output="json"):
        """Run one support command through main with a mocked HTTP boundary and a fixed clock."""
        with hermetic_main(side_effect=list(responses)) as (stdout, stderr, send), \
                patch.object(ADMIN.time, "time", return_value=NOW):
            code = ADMIN.main([*base, "--token-cache", "off", "--output", output, "support", *argv])
        return code, stdout.getvalue(), stderr.getvalue(), send

    @staticmethod
    def sent_bodies(send) -> list:
        """Decode the JSON body of every HTTP call."""
        return [json.loads(call.kwargs["body"]) for call in send.call_args_list]

    def test_each_command_posts_its_exact_body_without_query_parameters(self):
        cases = [
            (["attempts", "search", "--login", "alice@example.test", "--since", "2h", "--client-ip", "192.0.2.8",
              "--protocol", "imap", "--oidc-client-id", "webmail", "--limit", "10", "--audit-reference", "INC-42/a"],
             "authentication-attempts/search", {"attempts": [attempt(ATTEMPT_ID)]},
             {"schema_version": "1", "subject": {"login": "alice@example.test"},
              "filter": {"from": "2027-01-15T06:00:00Z", "until": "2027-01-15T08:00:00Z", "client_ip": "192.0.2.8",
                         "protocol": "imap", "oidc_client_id": "webmail"},
              "page": {"limit": 10}, "audit_reference": "INC-42/a"}),
            (["attempts", "search", "--account", "alice", "--from", "2027-01-01T00:00:00Z", "--until",
              "2027-01-02T00:00:00+01:00", "--saml-entity-id", "https://sp.example.test/", "--cursor", "opaque"],
             "authentication-attempts/search", {"attempts": [attempt(ATTEMPT_ID)]},
             {"schema_version": "1", "subject": {"account": "alice"},
              "filter": {"from": "2027-01-01T00:00:00Z", "until": "2027-01-02T00:00:00+01:00",
                         "saml_entity_id": "https://sp.example.test/"}, "page": {"cursor": "opaque"}}),
            (["attempts", "detail", "--attempt-id", ATTEMPT_ID, "--around", "2027-01-15T07:59:58Z"],
             "authentication-attempts/detail", {"attempt": attempt(ATTEMPT_ID)},
             {"schema_version": "1", "attempt_id": ATTEMPT_ID, "around": "2027-01-15T07:59:58Z"}),
            (["attempts", "detail", "--attempt-id", "rq1.Req_42-x", "--around", "2027-01-15T07:59:58.25Z", "--login",
              "alice"], "authentication-attempts/detail", {"attempt": attempt("rq1.Req_42-x")},
             {"schema_version": "1", "attempt_id": "rq1.Req_42-x", "around": "2027-01-15T07:59:58.250000Z",
              "subject": {"login": "alice"}}),
            (["bans", "search", "--ip", "2001:db8::8", "--since", "7d", "--ban-ref", BAN_REF],
             "bruteforce-bans/search", {"bans": [{"ban_ref": BAN_REF}]},
             {"schema_version": "1", "target": {"ip": "2001:db8::8"},
              "filter": {"from": "2027-01-08T08:00:00Z", "until": "2027-01-15T08:00:00Z", "ban_ref": BAN_REF},
              "page": {}}),
            (["bans", "search", "--network", "192.0.2.0/24", "--since", "30m", "--account", "alice", "--limit", "20"],
             "bruteforce-bans/search", {"bans": [{"ban_ref": BAN_REF}]},
             {"schema_version": "1", "target": {"network": "192.0.2.0/24"},
              "filter": {"from": "2027-01-15T07:30:00Z", "until": "2027-01-15T08:00:00Z"},
              "subject": {"account": "alice"}, "page": {"limit": 20}}),
        ]
        for argv, path, result, body in cases:
            with self.subTest(argv=argv):
                code, stdout, stderr, send = self.run_support(*argv, responses=[history_response(**result)])
                self.assertEqual(code, 0, stderr)
                self.assertEqual(send.call_count, 1)
                method, url = send.call_args.args
                self.assertEqual((method, url), ("POST", ADMIN.DEFAULT_URL + "/api/v1/support/" + path))
                self.assertEqual(urllib.parse.urlsplit(url).query, "")
                self.assertEqual(self.sent_bodies(send), [body])
                self.assertEqual(send.call_args.kwargs["headers"]["Authorization"], "Bearer synthetic")
                self.assertEqual(json.loads(stdout)["history"]["availability"], "available")
                self.assertEqual(stderr, "")

    def test_all_follows_next_cursor_with_an_unchanged_query_and_deduplicates(self):
        first, second, third = ("fl1." + digit * 32 for digit in "123")
        pages = [
            history_response(attempts=[attempt(first), attempt(second)], page={"limit": 2, "next_cursor": "c1"}),
            history_response(attempts=[attempt(second), attempt(third)], page={"limit": 2, "next_cursor": "c2"}),
            history_response(attempts=[], result_basis="no_matches", page={"limit": 2, "next_cursor": None}),
        ]
        code, stdout, stderr, send = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                      "--limit", "2", "--all", responses=pages)
        self.assertEqual(code, 0, stderr)
        bodies = self.sent_bodies(send)
        self.assertEqual([body.pop("page") for body in bodies], [{"limit": 2}, {"limit": 2, "cursor": "c1"},
                                                                 {"limit": 2, "cursor": "c2"}])
        self.assertEqual(bodies, [bodies[0]] * 3)
        self.assertTrue(all(urllib.parse.urlsplit(call.args[1]).query == "" for call in send.call_args_list))
        merged = json.loads(stdout)
        self.assertEqual([item["attempt_id"] for item in merged["attempts"]], [first, second, third])
        self.assertEqual((merged["pages"], merged["result_basis"], merged["page"]["next_cursor"]),
                         (3, "matches_found", None))
        self.assertEqual(stderr, "")

    def test_all_deduplicates_bans_by_ban_ref_and_lifecycle_events_by_value(self):
        other = "f" * 32
        pages = [
            history_response(bans=[{"ban_ref": BAN_REF, "rule": "r1"}], releases=[{"at": "t1"}],
                             page={"limit": 1, "next_cursor": "b1"}),
            history_response(bans=[{"ban_ref": BAN_REF, "rule": "r1"}, {"ban_ref": other, "rule": "r2"}],
                             releases=[{"at": "t1"}, {"at": "t2"}], page={"limit": 1, "next_cursor": None}),
        ]
        code, stdout, _, send = self.run_support("bans", "search", "--ip", "192.0.2.8", "--since", "1d", "--all",
                                                 responses=pages)
        self.assertEqual((code, send.call_count), (0, 2))
        merged = json.loads(stdout)
        self.assertEqual([ban["ban_ref"] for ban in merged["bans"]], [BAN_REF, other])
        self.assertEqual(merged["releases"], [{"at": "t1"}, {"at": "t2"}])
        self.assertEqual(merged["pages"], 2)

    def test_all_never_hides_an_earlier_partial_page(self):
        pages = [
            history_response("partial", ("source_lagging",), attempts=[attempt(ATTEMPT_ID)],
                             page={"next_cursor": "c1"}),
            history_response(attempts=[attempt("rq1.second")], page={"next_cursor": None}),
        ]
        code, stdout, stderr, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h", "--all",
                                                   responses=pages)
        self.assertEqual(code, 3)
        history = json.loads(stdout)["history"]
        self.assertEqual((history["availability"], history["conditions"]), ("partial", ["source_lagging"]))
        self.assertIn("source_lagging", stderr)

    def test_all_stops_after_the_page_cap_and_names_the_cursor(self):
        pages = [history_response(attempts=[attempt(f"rq1.r{index}")], page={"next_cursor": f"c{index}"})
                 for index in range(ADMIN.SUPPORT_MAX_PAGES + 1)]
        code, stdout, stderr, send = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                      "--all", responses=pages)
        self.assertEqual((code, send.call_count), (0, ADMIN.SUPPORT_MAX_PAGES))
        self.assertEqual(json.loads(stdout)["pages"], ADMIN.SUPPORT_MAX_PAGES)
        self.assertIn(f"stopped after {ADMIN.SUPPORT_MAX_PAGES} pages", stderr)
        self.assertIn(f"--cursor c{ADMIN.SUPPORT_MAX_PAGES - 1}", stderr)

    def test_basic_credentials_are_sent_and_authorized_by_the_server(self):
        code, _, stderr, send = self.run_support(
            "attempts", "search", "--login", "alice", "--since", "1h",
            base=("--basic-user", "operator", "--basic-password", "synthetic"),
            responses=[history_response(attempts=[attempt("rq1.r1")])])
        self.assertEqual(code, 0, stderr)
        self.assertTrue(send.call_args.kwargs["headers"]["Authorization"].startswith("Basic "))

    def test_client_credentials_must_request_the_history_scope(self):
        base = ("--client-id", "support", "--client-secret", "synthetic")
        code, _, stderr, send = self.run_support("bans", "search", "--ip", "192.0.2.8", "--since", "1h", base=base)
        self.assertEqual(code, 1)
        send.assert_not_called()
        self.assertIn("nauthilus:history_read scope", stderr)
        token = json_response(200, b'{"access_token":"issued","expires_in":60}')
        code, _, stderr, send = self.run_support("bans", "search", "--ip", "192.0.2.8", "--since", "1h",
                                                 base=(*base, "--scopes", "nauthilus:history_read"),
                                                 responses=[token, history_response(bans=[{"ban_ref": BAN_REF}])])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(send.call_args.kwargs["headers"]["Authorization"], "Bearer issued")

    def test_client_credentials_may_request_only_the_equivalent_detail_scope(self):
        base = ("--client-id", "support", "--client-secret", "synthetic", "--scopes", "nauthilus:history_detail")
        token = json_response(200, b'{"access_token":"issued","expires_in":60}')
        code, _, stderr, send = self.run_support("bans", "search", "--ip", "192.0.2.8", "--since", "1h", base=base,
                                                 responses=[token, history_response(bans=[{"ban_ref": BAN_REF}])])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(send.call_args.kwargs["headers"]["Authorization"], "Bearer issued")

    def test_window_is_validated_before_any_request(self):
        cases = {
            "longer than 31 days": ["--from", "2027-01-01T00:00:00Z", "--until", "2027-02-01T00:00:01Z"],
            "since longer than 31 days": ["--since", "32d"],
            "same instant": ["--from", "2027-01-01T00:00:00Z", "--until", "2027-01-01T01:00:00+01:00"],
            "reversed": ["--from", "2027-01-02T00:00:00Z", "--until", "2027-01-01T00:00:00Z"],
            "since with from": ["--since", "1h", "--from", "2027-01-01T00:00:00Z"],
            "missing until": ["--from", "2027-01-01T00:00:00Z"],
            "missing window": [],
        }
        for name, window in cases.items():
            with self.subTest(name):
                code, stdout, stderr, send = self.run_support("attempts", "search", "--login", "alice", *window)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn("error:", stderr)
                send.assert_not_called()
        code, _, stderr, _ = self.run_support("attempts", "search", "--login", "alice", "--from",
                                              "2027-01-01T00:00:00Z", "--until", "2027-02-01T00:00:00Z",
                                              responses=[history_response(attempts=[attempt(ATTEMPT_ID)])])
        self.assertEqual(code, 0, stderr)

    def test_malformed_arguments_are_usage_errors(self):
        cases = [
            ["attempts", "search", "--since", "1h"],
            ["attempts", "search", "--login", "a", "--account", "b", "--since", "1h"],
            ["attempts", "search", "--login", "a", "--since", "1h", "--limit", "51"],
            ["attempts", "search", "--login", "a", "--since", "90"],
            ["attempts", "search", "--login", "a", "--from", "2027-01-01 00:00:00", "--until", "2027-01-02T00:00:00Z"],
            ["attempts", "search", "--login", "a", "--since", "1h", "--client-ip", "192.0.2.300"],
            ["attempts", "search", "--login", "a", "--since", "1h", "--audit-reference", "has space"],
            ["attempts", "detail", "--attempt-id", "fl1.ABC", "--around", "2027-01-01T00:00:00Z"],
            ["attempts", "detail", "--attempt-id", ATTEMPT_ID],
            ["bans", "search", "--since", "1h"],
            ["bans", "search", "--ip", "192.0.2.8", "--network", "192.0.2.0/24", "--since", "1h"],
            ["bans", "search", "--network", "192.0.2.8", "--since", "1h"],
            ["bans", "search", "--ip", "192.0.2.8", "--since", "1h", "--limit", "21"],
            ["bans", "search", "--ip", "192.0.2.8", "--since", "1h", "--ban-ref", "ABC"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as raised:
                    self.run_support(*argv)
                self.assertEqual(raised.exception.code, 2)

    def test_partial_history_exits_3_with_a_condition_warning(self):
        response = history_response("partial", ("source_lagging", "late_events"), attempts=[attempt(ATTEMPT_ID)])
        code, stdout, stderr, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                   responses=[response])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(stdout)["attempts"][0]["outcome"], "failure")
        self.assertEqual(stderr.count("\n"), 1)
        self.assertIn("warning: history availability is partial (conditions: source_lagging, late_events)", stderr)

    def test_rejected_queries_map_error_codes_to_exit_codes(self):
        proxy = ADMIN.Response(503, "Service Unavailable", {"content-type": "text/html"}, b"<html/>", "<html/>")
        cases = [
            (history_error(503, "HISTORY_SOURCE_UNAVAILABLE"), 4, "retry later"),
            (history_error(503, "HISTORY_NOT_CONFIGURED"), 4, "HISTORY_NOT_CONFIGURED"),
            (history_error(429, "HISTORY_BUSY"), 4, "retry later"),
            (history_error(500, "HISTORY_TIMEOUT"), 4, "HISTORY_TIMEOUT"),
            (proxy, 4, "HTTP 503"),
            (history_error(422, "QUERY_TOO_BROAD"), 5, "narrow the window"),
            (history_error(403, "FORBIDDEN"), 1, "needs nauthilus:history_read"),
            (history_error(401, "UNAUTHORIZED"), 1, "needs nauthilus:history_read"),
            (history_error(400, "WINDOW_TOO_LARGE"), 1, "WINDOW_TOO_LARGE"),
            (history_error(500, "INTERNAL_ERROR"), 1, "INTERNAL_ERROR"),
            (ConnectionRefusedError("refused"), 1, "refused"),
            (ADMIN.http.client.BadStatusLine("garbage"), 1, "support history request failed"),
        ]
        for response, expected, message in cases:
            with self.subTest(expected=expected, message=message):
                code, stdout, stderr, _ = self.run_support("bans", "search", "--ip", "192.0.2.8", "--since", "1h",
                                                           responses=[response])
                self.assertEqual((code, stdout), (expected, ""))
                self.assertIn(message, stderr)

    def test_empty_available_result_exits_0_with_a_note(self):
        cases = [
            (["attempts", "search", "--login", "alice", "--since", "1h"], {"attempts": []}, "no login happened"),
            (["attempts", "detail", "--attempt-id", ATTEMPT_ID, "--around", "2027-01-15T07:59:58Z"],
             {"attempt": None}, "no login happened"),
            (["bans", "search", "--ip", "192.0.2.8", "--since", "1h"], {"bans": []}, "no ban happened"),
        ]
        for argv, result, proof in cases:
            with self.subTest(argv=argv):
                response = history_response(result_basis="no_matches", **result)
                code, stdout, stderr, _ = self.run_support(*argv, responses=[response])
                self.assertEqual(code, 0)
                self.assertTrue(stdout)
                self.assertIn("result_basis=no_matches, conditions: none", stderr)
                self.assertIn("an empty result does not prove that " + proof, stderr)

    def test_paged_output_keeps_the_existing_output_modes(self):
        pages = [history_response(attempts=[attempt(ATTEMPT_ID)], page={"next_cursor": None})]
        code, stdout, _, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h", "--all",
                                              responses=pages, output="headers")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["headers"]["cache-control"], "no-store")

    def test_summary_renders_completion_and_keeps_older_answers_honest(self):
        complete = {"attempt_id": "fl1." + "3" * 32, "kind": "flow", "outcome": "succeeded",
                    "outcome_basis": "oidc_tokens_issued", "final_outcome_observed": True, "progress": "tokens_issued",
                    "steps": {"primary": "recorded", "second_factor": "recorded", "code_issuance": "recorded",
                              "code_redemption": "recorded"},
                    "completion": {"state": "tokens_issued", "authentication": "authenticated_in_flow"},
                    "findings": [], "recording": {"known_gaps": []}}
        older = {"attempt_id": "fl1." + "4" * 32, "kind": "flow", "outcome": "not_observed", "outcome_basis": "none",
                 "final_outcome_observed": False, "progress": "second_factor_completed",
                 "steps": {"primary": "recorded", "second_factor": "recorded"},
                 "findings": [{"code": "SECOND_FACTOR_REJECTED"}],
                 "recording": {"known_gaps": ["FLOW_COMPLETION_NEVER_RECORDED"]}}
        response = history_response(attempts=[complete, older])
        code, stdout, stderr, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                   "--summary", responses=[response])
        self.assertEqual(code, 0, stderr)
        header, first, second = stdout.strip().splitlines()
        self.assertEqual(header, "result_basis=matches_found availability=available completion_since=-")
        self.assertIn("outcome=succeeded/oidc_tokens_issued final=true progress=tokens_issued "
                      "steps=recorded/recorded/recorded/recorded completion=tokens_issued "
                      "authentication=authenticated_in_flow findings=- gaps=-", first)
        self.assertIn("outcome=not_observed/none final=false progress=second_factor_completed "
                      "steps=recorded/recorded/-/- completion=- authentication=- findings=SECOND_FACTOR_REJECTED "
                      "gaps=FLOW_COMPLETION_NEVER_RECORDED", second)

    def test_detail_summary_lists_events_with_the_answered_status(self):
        event = {"sequence": 1, "occurred_at": "2026-11-17T18:34:56Z", "stage": "primary_authentication",
                 "code": "PRIMARY_AUTHENTICATION_SUCCEEDED", "context": {"transport_status": 302},
                 "decision": {"answered_status_code": 200, "answered_status_message": "OK"}}
        older = {"sequence": 2, "occurred_at": "2026-11-17T18:35:07Z", "stage": "second_factor",
                 "code": "SECOND_FACTOR_ACCEPTED", "context": {}, "decision": None}
        detail = {"attempt_id": ATTEMPT_ID, "kind": "flow", "outcome": "not_observed", "events": [event, older]}
        code, stdout, stderr, _ = self.run_support("attempts", "detail", "--attempt-id", ATTEMPT_ID, "--around",
                                                   "2026-11-17T18:34:56Z", "--summary",
                                                   responses=[history_response(attempt=detail)])
        self.assertEqual(code, 0, stderr)
        lines = stdout.strip().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[2], "  #1 2026-11-17T18:34:56Z stage=primary_authentication "
                                   "code=PRIMARY_AUTHENTICATION_SUCCEEDED answered=200 message=\"OK\" transport=302")
        self.assertEqual(lines[3], "  #2 2026-11-17T18:35:07Z stage=second_factor code=SECOND_FACTOR_ACCEPTED "
                                   "answered=- message=- transport=-")

    def test_ban_context_and_response_mode_travel_in_the_body(self):
        code, _, stderr, send = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                 "--include-ban-context", "--response-mode", "compact",
                                                 responses=[history_response(attempts=[], response_mode="compact",
                                                                             attempt_summaries=[attempt(ATTEMPT_ID)],
                                                                             ban_contexts=[])])
        self.assertEqual(code, 0, stderr)
        body = self.sent_bodies(send)[0]
        self.assertEqual((body["include_ban_context"], body["response_mode"]), (True, "compact"))
        self.assertNotIn("no attempt", stderr)

        _, _, _, send = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                         responses=[history_response(attempts=[attempt(ATTEMPT_ID)])])
        self.assertFalse({"include_ban_context", "response_mode"} & set(self.sent_bodies(send)[0]))

    def test_all_merges_compact_summaries_and_ban_contexts_only_when_present(self):
        first, second = ("fl1." + digit * 32 for digit in "12")
        pages = [
            history_response(attempts=[], response_mode="compact", attempt_summaries=[attempt(first)],
                             ban_contexts=[{"request_id": "r1"}], ban_history={"availability": "available", "conditions": []},
                             page={"limit": 1, "next_cursor": "c1"}),
            history_response(attempts=[], response_mode="compact", attempt_summaries=[attempt(second)],
                             ban_contexts=[{"request_id": "r1"}, {"request_id": "r2"}],
                             ban_history={"availability": "partial", "conditions": ["CANDIDATE_NETWORKS_PARTIAL"]},
                             page={"limit": 1, "next_cursor": None}),
        ]
        code, stdout, stderr, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                   "--response-mode", "compact", "--include-ban-context", "--all",
                                                   responses=pages)
        self.assertEqual(code, 0, stderr)
        merged = json.loads(stdout)
        self.assertEqual([item["attempt_id"] for item in merged["attempt_summaries"]], [first, second])
        self.assertEqual([item["request_id"] for item in merged["ban_contexts"]], ["r1", "r2"])
        self.assertEqual(merged["ban_history"]["availability"], "partial")
        self.assertIn("brute-force history availability is partial", stderr)

        _, stdout, _, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h", "--all",
                                           responses=[history_response(attempts=[attempt(first)],
                                                                       page={"limit": 1, "next_cursor": None})])
        self.assertFalse({"attempt_summaries", "ban_contexts", "ban_history"} & set(json.loads(stdout)))

    def test_summary_renders_compact_attempts_and_ban_contexts(self):
        summary = {"attempt_id": "rq1.req-1", "kind": "request", "outcome": "rejected",
                   "outcome_basis": "request_terminal_answer", "final_outcome_observed": True,
                   "reason": "REJECTED_BY_BRUTE_FORCE_PROTECTION", "finding_codes": ["REJECTED_BY_BRUTE_FORCE_PROTECTION"],
                   "client_ips": ["203.0.113.42"], "request_ids": ["req-1"], "known_gaps": []}
        context = {"request_id": "req-1", "attempt_id": "rq1.req-1", "status": "matched", "limitations": [],
                   "bans": [{"ban_ref": BAN_REF, "network": "203.0.113.42/32", "rule": "example_failed_logins",
                             "activated_at": "2027-01-15T07:50:00Z", "planned_end": "2027-01-15T08:50:00Z",
                             "end": {"reason": "planned_end_after_window"}, "subject_relation": "HIT_EXISTING_BAN",
                             "attribution": {"code": "OTHER_ACCOUNTS_ONLY", "other_contributors": "observed",
                                             "counts": {"subject_by_account": 0, "subject_by_login_claim": 0,
                                                        "other_accounts": 2}},
                             "evidence": {"completeness": "complete", "limitations": []}}]}
        response = history_response(attempts=[], response_mode="compact", attempt_summaries=[summary],
                                    ban_contexts=[context])
        code, stdout, stderr, _ = self.run_support("attempts", "search", "--login", "alice", "--since", "1h",
                                                   "--response-mode", "compact", "--include-ban-context", "--summary",
                                                   responses=[response])
        self.assertEqual(code, 0, stderr)
        _, line, request, ban = stdout.strip().splitlines()
        self.assertIn("rq1.req-1 request outcome=rejected/request_terminal_answer final=true "
                      "reason=REJECTED_BY_BRUTE_FORCE_PROTECTION", line)
        self.assertEqual(request, "  ban-context req-1 attempt=rq1.req-1 status=matched limitations=-")
        self.assertIn("relation=HIT_EXISTING_BAN attribution=OTHER_ACCOUNTS_ONLY others=observed subject=0 "
                      "other_accounts=2 completeness=complete limitations=-", ban)

    def test_help_documents_the_exit_codes(self):
        for argv in (["support", "--help"], ["support", "attempts", "search", "--help"]):
            with self.subTest(argv=argv):
                text = help_output(self, argv)
                for line in ("3  processed, but history is partial", "4  history unavailable or busy (HTTP 503 or 429)",
                             "5  query too broad (HTTP 422)", "2  command-line usage error"):
                    self.assertIn(line, text)


def config_report(outcome, *, status=200, restart_classes=(), errors=()):
    """Build the response of a configuration validation or reload with the given outcome."""
    body = {"outcome": outcome, "generation": 3, "started_at": "2027-01-15T08:00:00Z", "duration_seconds": 0.25,
            "restart_classes": list(restart_classes), "errors": list(errors)}
    return ADMIN.Response(status, "", {"content-type": "application/json"}, json.dumps(body).encode(), body)


class ConfigCommandTest(unittest.TestCase):
    """Keep the configuration commands on their routes and their outcomes on documented exit codes."""

    def run_config(self, command, *, responses):
        """Run one config command through main with a mocked HTTP boundary."""
        with hermetic_main(side_effect=list(responses)) as (stdout, stderr, send):
            code = ADMIN.main(["--bearer-token", "synthetic", "--token-cache", "off", "--output", "json", "config",
                               command])
        return code, stdout.getvalue(), stderr.getvalue(), send

    def test_each_command_uses_its_route_without_a_body(self):
        status = ADMIN.Response(200, "OK", {"content-type": "application/json"}, b'{"generation":3}', {"generation": 3})
        cases = [("status", "GET", status), ("validate", "POST", config_report("valid")),
                 ("reload", "POST", config_report("applied"))]
        for command, method, response in cases:
            with self.subTest(command=command):
                code, stdout, stderr, send = self.run_config(command, responses=[response])
                self.assertEqual((code, stderr), (0, ""))
                self.assertEqual(json.loads(stdout), response.parsed)
                self.assertEqual(send.call_args.args, (method, ADMIN.DEFAULT_URL + "/api/v1/config/" + command))
                self.assertIsNone(send.call_args.kwargs["body"])

    def test_reported_outcomes_map_to_exit_codes_and_keep_the_report_on_stdout(self):
        cases = [
            (config_report("restart_required", status=409, restart_classes=("backend order", "LDAP workers"),
                           errors=("restart required: changed configuration classes: backend order; LDAP workers",)), 6,
             ("configuration outcome: restart_required", "restart-bound class changed: backend order",
              "restart-bound class changed: LDAP workers", "reason: restart required")),
            (config_report("rejected", status=422, errors=("identity.oidc.issuer is required",)), 7,
             ("configuration outcome: rejected", "reason: identity.oidc.issuer is required")),
            (config_report("applied_with_errors", errors=("reloadable redis apply config failed",)), 8,
             ("configuration outcome: applied_with_errors", "reason: reloadable redis apply config failed")),
        ]
        for command in ("validate", "reload"):
            for response, expected, notes in cases:
                with self.subTest(command=command, expected=expected):
                    code, stdout, stderr, _ = self.run_config(command, responses=[response])
                    self.assertEqual(code, expected)
                    self.assertEqual(json.loads(stdout), response.parsed)
                    for note in notes:
                        self.assertIn(note, stderr)

    def test_other_failures_are_plain_errors(self):
        def error(status, message):
            body = {"error": message}
            return ADMIN.Response(status, "", {"content-type": "application/json"}, json.dumps(body).encode(), body)

        unknown = ADMIN.Response(200, "OK", {"content-type": "application/json"}, b'{"outcome":"new"}', {"outcome": "new"})
        proxy = ADMIN.Response(409, "Conflict", {"content-type": "text/html"}, b"<html/>", "<html/>")
        cases = [
            (error(403, "missing required scope: nauthilus:config_write or nauthilus:admin"), "nauthilus:config_write"),
            (error(503, "configuration control is not available"), "configuration control is not available"),
            (unknown, "returned no known outcome"),
            (proxy, "returned no known outcome"),
            (ConnectionRefusedError("refused"), "refused"),
        ]
        for response, message in cases:
            with self.subTest(message=message):
                code, stdout, stderr, _ = self.run_config("reload", responses=[response])
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn(message, stderr)

    def test_help_documents_the_exit_codes(self):
        for argv in (["config", "--help"], ["config", "reload", "--help"]):
            with self.subTest(argv=argv):
                text = help_output(self, argv)
                for line in ("6  restart required", "7  rejected", "8  applied with errors"):
                    self.assertIn(line, text)


class ManagementCredentialTest(unittest.TestCase):
    """Keep the management credentials intact on the wire and out of error messages."""

    def test_client_credentials_are_form_encoded_for_the_token_endpoint(self):
        # RFC 6749 section 2.3.1: the server form-decodes both Basic values, so ":", "+" and "%" travel encoded.
        client_id, secret = "ops:client +", "kq3+Zb/8x0Y%41 =\u00e4"
        token = json_response(200, b'{"access_token":"issued","expires_in":60}')
        cases = [("basic", "ops%3Aclient+%2B:kq3%2BZb%2F8x0Y%2541+%3D%C3%A4", "grant_type=client_credentials"),
                 ("post", None, "client_id=ops%3Aclient+%2B&client_secret=kq3%2BZb%2F8x0Y%2541+%3D%C3%A4")]
        for method, basic, body in cases:
            with self.subTest(method=method), hermetic_main(return_value=token) as (_, _, send):
                config = ADMIN.build_config(ADMIN.build_parser().parse_args(
                    ["--client-id", client_id, "--client-secret", secret, "--client-auth-method", method,
                     "--token-cache", "off", "token", "status"]))
                ADMIN.NauthilusClient(config)._fetch_access_token()

                authorization = send.call_args.kwargs["headers"].get("Authorization")
                if basic is None:
                    self.assertIsNone(authorization)
                else:
                    scheme, value = authorization.split(" ")
                    self.assertEqual((scheme, ADMIN.base64.b64decode(value).decode("ascii")), ("Basic", basic))
                self.assertIn(body, send.call_args.kwargs["body"].decode("ascii"))

    def test_a_secret_comes_from_the_first_layer_that_names_it(self):
        # A layer is the command line, then the process environment, then the env file. A secret file of a
        # layer counts like its value, so a file named on the command line wins over a value in the environment.
        with tempfile.TemporaryDirectory() as directory:
            cli_file, env_secret_file, env_file = (Path(directory) / name for name in ("cli", "env", "client.env"))
            cli_file.write_text("from-cli-file\n")
            env_secret_file.write_text("from-env-file\n")
            env_file.write_text("NAUTHILUS_CLIENT_SECRET=from-env-file-value\n")
            cases = [
                (["--client-secret-file", str(cli_file)], {"NAUTHILUS_CLIENT_SECRET": "from-env"}, "from-cli-file"),
                (["--client-secret", "from-cli"], {"NAUTHILUS_CLIENT_SECRET_FILE": str(env_secret_file)}, "from-cli"),
                ([], {"NAUTHILUS_CLIENT_SECRET_FILE": str(env_secret_file)}, "from-env-file"),
                ([], {"NAUTHILUS_CLIENT_SECRET": "from-env"}, "from-env"),
                ([], {}, "from-env-file-value"),
            ]
            for cli, environment, expected in cases:
                with self.subTest(cli=cli, environment=sorted(environment)), \
                        patch.dict(ADMIN.os.environ, environment, clear=True):
                    args = ADMIN.build_parser().parse_args(["--env-file", str(env_file), *cli, "token", "status"])
                    self.assertEqual(ADMIN.build_config(args).client_secret, expected)

    def test_an_invalid_env_file_line_is_named_by_its_number_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "env"
            path.write_text("NAUTHILUS_URL=https://example.test\n# comment\nNAUTHILUS_CLIENT_SECRET synthetic-value\n",
                            encoding="utf-8")
            with self.assertRaises(ADMIN.ClientError) as raised:
                ADMIN.load_env_file(str(path))

        self.assertIn("line 3", str(raised.exception))
        self.assertNotIn("synthetic-value", str(raised.exception))


# The secret and its digest are the vector of the server tests (server/config/oidc_client_secret_test.go), so the
# command and the verifier are pinned to the same value.
DIGEST_SECRET = "correct horse battery staple"
DIGEST_VALUE = "sha256:c4bbcb1fbec99d65bf59d85c8cb62ee2db963f0fe106f483d9afa73bd4e39a8a"


def digest_of(data: bytes) -> str:
    """Return the value the digest command must print for the given secret bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ManagedCommandHarness:
    """Run the commands of one kind of managed resource against mocked answers; COMMAND names the kind."""

    COMMAND: tuple[str, ...] = ()

    @staticmethod
    def answer(payload=None, status=200, headers=None, content_type="application/json"):
        """Build the response the mocked HTTP boundary returns."""
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        return ADMIN.Response(status, "OK", {"content-type": content_type, **(headers or {})}, body, payload)

    def run_command(self, argv, *responses, stdin=None):
        """Run a command against the given responses; returns the exit code, stdout, stderr and the requests."""
        with hermetic_main(side_effect=list(responses)) as (stdout, stderr, http), \
                patch.object(ADMIN.sys, "stdin", stdin if stdin is not None else ADMIN.sys.stdin):
            code = ADMIN.main(["--bearer-token", "synthetic", *self.COMMAND, *argv])

        requests = [(call.args[0], call.args[1], json.loads(call.kwargs["body"]) if call.kwargs["body"] else None,
                     call.kwargs["headers"].get("If-Match")) for call in http.call_args_list]

        return code, stdout.getvalue(), stderr.getvalue(), requests


class ManagedClientCommandTest(ManagedCommandHarness, unittest.TestCase):
    """Pin the requests of the managed client commands, where their secrets come from, and how problems read."""

    COMMAND = ("oidc", "clients")
    CLIENTS = ADMIN.DEFAULT_URL + "/api/v1/identity/oidc/clients"
    SETTINGS = {"client_id": "app-one", "redirect_uris": ["https://app.example.test/callback"]}

    def test_reads_name_the_tenant_and_follow_the_pages(self):
        first = self.answer({"clients": [{"client_id": "alpha"}], "next": "alpha"})
        last = self.answer({"clients": [{"client_id": "portal", "source": "file"}]})

        code, stdout, _, requests = self.run_command(["list", "--tenant", "acme", "--source", "managed"], first, last)

        self.assertEqual(code, 0)
        self.assertEqual([entry["client_id"] for entry in json.loads(stdout)["clients"]], ["alpha", "portal"])
        self.assertEqual([urllib.parse.parse_qs(urllib.parse.urlsplit(url).query) for _, url, _, _ in requests], [
            {"tenant": ["acme"], "source": ["managed"], "limit": ["500"]},
            {"tenant": ["acme"], "source": ["managed"], "limit": ["500"], "after": ["alpha"]},
        ])

        code, _, _, requests = self.run_command(["show", "a/b"], self.answer({"client_id": "a/b"}))
        self.assertEqual((code, requests), (0, [("GET", self.CLIENTS + "/a%2Fb", None, None)]))

    def test_create_sends_the_settings_and_marks_a_generated_secret(self):
        created = self.answer({"client_id": "app-one", "client_secret": "generated-once"}, status=201)

        code, stdout, stderr, requests = self.run_command(
            ["create", "--data", json.dumps(self.SETTINGS), "--dry-run"], created)

        self.assertEqual(code, 0)
        self.assertEqual(requests, [("POST", self.CLIENTS + "?dry_run=true", self.SETTINGS, None)])
        self.assertIn("generated-once", stdout)
        self.assertIn("shown this once", stderr)

        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "client.json"
            settings.write_text(json.dumps({"redirect_uris": []}), encoding="utf-8")
            secret = Path(directory) / "secret"
            secret.write_text("s" * 40 + "\n", encoding="utf-8")

            code, stdout, stderr, requests = self.run_command(
                ["create", "app-two", "--data-file", str(settings), "--secret-file", str(secret)],
                self.answer({"client_id": "app-two"}, status=201))

        self.assertEqual(code, 0)
        self.assertEqual(requests[0][2], {"client_id": "app-two", "redirect_uris": [], "client_secret": "s" * 40})
        self.assertNotIn("s" * 40, stdout + stderr)
        self.assertNotIn("shown this once", stderr)

    def test_a_public_key_file_makes_a_key_based_client(self):
        pem = "-----BEGIN PUBLIC KEY-----\nsynthetic\n-----END PUBLIC KEY-----\n"

        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "client.pem"
            key.write_text(pem, encoding="utf-8")

            code, _, _, requests = self.run_command(
                ["create", "--data", json.dumps(self.SETTINGS), "--public-key-file", str(key)],
                self.answer({"client_id": "app-one"}, status=201))
            self.assertEqual((code, requests[0][2]), (0, {
                **self.SETTINGS, "client_public_key": pem, "token_endpoint_auth_method": "private_key_jwt"}))

            # A method the settings name stays; the server then says what does not fit.
            named = {**self.SETTINGS, "token_endpoint_auth_method": "client_secret_post"}
            current = self.answer({"client_id": "app-one"}, headers={"etag": '"7"'})
            code, _, _, requests = self.run_command(
                ["replace", "app-one", "--data", json.dumps(named), "--public-key-file", str(key)],
                current, self.answer(named))
            self.assertEqual((code, requests[1][2]), (0, {**named, "client_public_key": pem}))

            # The file takes the place of a key in the settings: that is how a key is changed.
            shown = {**self.SETTINGS, "client_public_key": "old", "token_endpoint_auth_method": "private_key_jwt"}
            code, _, _, requests = self.run_command(
                ["replace", "app-one", "--data", json.dumps(shown), "--public-key-file", str(key)],
                current, self.answer(shown))
            self.assertEqual((code, requests[1][2]), (0, {**shown, "client_public_key": pem}))

    def test_a_secret_is_never_an_argument(self):
        # The server matches field names without regard to case, so no spelling of the field may pass.
        for argv in (["create", "--data", json.dumps({**self.SETTINGS, "client_secret": "x" * 40})],
                     ["create", "--data", json.dumps({**self.SETTINGS, "Client_Secret": "x" * 40})],
                     ["replace", "app-one", "--data", json.dumps({**self.SETTINGS, "CLIENT_SECRET": "x" * 40})],
                     ["secret", "set", "app-one", "--secret-file", "-"]):
            with self.subTest(argv=argv):
                stdin = io.TextIOWrapper(io.BytesIO(b""))
                code, _, stderr, requests = self.run_command(argv, stdin=stdin)
                self.assertEqual((code, requests), (1, []))
                self.assertNotIn("x" * 40, stderr)

        for argv in (["create", "--secret", "value"], ["secret", "set", "app-one", "--secret", "value"],
                     ["secret", "set", "app-one", "value"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                ADMIN.main(["--bearer-token", "synthetic", "oidc", "clients", *argv])

    def test_secret_commands_post_to_the_secret_of_the_client(self):
        code, _, stderr, requests = self.run_command(
            ["secret", "rotate", "app-one"], self.answer({"client_id": "app-one", "client_secret": "new"}))
        self.assertEqual((code, requests), (0, [("POST", self.CLIENTS + "/app-one/secret", None, None)]))
        self.assertIn("shown this once", stderr)

        stdin = io.TextIOWrapper(io.BytesIO(b"k" * 32 + b"\n"))
        code, stdout, stderr, requests = self.run_command(
            ["secret", "set", "app-one", "--secret-file", "-", "--tenant", "acme"],
            self.answer({"client_id": "app-one"}), stdin=stdin)
        self.assertEqual((code, requests), (
            0, [("POST", self.CLIENTS + "/app-one/secret?tenant=acme", {"client_secret": "k" * 32}, None)]))
        self.assertNotIn("k" * 32, stdout + stderr)

    def test_history_and_rollback_name_the_version(self):
        history = self.answer({"client_id": "app-one", "versions": [{"revision": 5, "operation": "create"}]})
        code, stdout, _, requests = self.run_command(["history", "app-one", "--tenant", "acme"], history)
        self.assertEqual((code, requests), (0, [("GET", self.CLIENTS + "/app-one/history?tenant=acme", None, None)]))
        self.assertEqual(json.loads(stdout)["versions"][0]["revision"], 5)

        current = self.answer({"client_id": "app-one"}, headers={"etag": '"7"'})
        code, _, stderr, requests = self.run_command(
            ["rollback", "app-one", "--to", "5"], current, self.answer({"client_id": "app-one"}))
        self.assertEqual((code, requests), (0, [
            ("GET", self.CLIENTS + "/app-one", None, None),
            ("POST", self.CLIENTS + "/app-one/rollback", {"revision": 5}, '"7"'),
        ]))
        self.assertNotIn("shown this once", stderr)

        code, _, stderr, requests = self.run_command(
            ["rollback", "app-one", "--to", "5", "--revision", "9", "--dry-run"],
            self.answer({"client_id": "app-one", "client_secret": "generated-once"}))
        self.assertEqual((code, requests), (0, [
            ("POST", self.CLIENTS + "/app-one/rollback?dry_run=true", {"revision": 5}, '"9"')]))
        self.assertIn("shown this once", stderr)

        for argv in (["rollback", "app-one"], ["rollback", "app-one", "--to", "0"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                ADMIN.main(["--bearer-token", "synthetic", "oidc", "clients", *argv])

    def test_conditional_writes_send_the_revision_they_read_or_were_given(self):
        current = self.answer({"client_id": "app-one"}, headers={"etag": '"7"'})

        code, _, _, requests = self.run_command(
            ["replace", "app-one", "--data", json.dumps(self.SETTINGS)], current, self.answer(self.SETTINGS))
        self.assertEqual((code, requests), (0, [
            ("GET", self.CLIENTS + "/app-one", None, None), ("PUT", self.CLIENTS + "/app-one", self.SETTINGS, '"7"'),
        ]))

        code, _, _, requests = self.run_command(
            ["delete", "app-one", "--revision", "9", "--dry-run"], self.answer({"revision": 0, "dry_run": True}))
        self.assertEqual((code, requests), (0, [("DELETE", self.CLIENTS + "/app-one?dry_run=true", None, '"9"')]))

        # A file client carries no entity tag: the command stops before it writes.
        code, _, stderr, requests = self.run_command(["delete", "portal"], self.answer({"client_id": "portal"}))
        self.assertEqual((code, len(requests)), (1, 1))
        self.assertIn("not a managed client", stderr)

    def test_the_client_named_is_not_the_credential_of_the_caller(self):
        token = self.answer({"access_token": "synthetic", "expires_in": 60})
        with hermetic_main(side_effect=[token, self.answer({"client_id": "app-one"})]) as (_, stderr, http):
            code = ADMIN.main(["--client-id", "operator", "--client-secret", "operator-secret", "--token-cache", "off",
                               "oidc", "clients", "show", "app-one"])

        self.assertEqual((code, stderr.getvalue()), (0, ""))
        authorization = http.call_args_list[0].kwargs["headers"]["Authorization"]
        self.assertEqual(ADMIN.base64.b64decode(authorization.removeprefix("Basic ")), b"operator:operator-secret")
        self.assertEqual(http.call_args_list[1].args, ("GET", self.CLIENTS + "/app-one"))

    DOCUMENT = {"identity": {"oidc": {"clients": [
        {"client_id": "app-one", "client_secret_digest": "sha256:" + "ab" * 32},
        {"client_id": "app-two", "token_endpoint_auth_method": "none"},
    ]}}}

    @staticmethod
    def report(status=200, **summary):
        """Build the report of an import; a status of 409 or 503 makes it the problem of an incomplete one."""
        counts = {outcome: 0 for outcome in ("created", "replaced", "unchanged", "deleted", "failed", "skipped")}
        report = {"clients": [], "summary": {**counts, **summary}, "revision": 7, "complete": status == 200}
        if status != 200:
            report.update(type="urn:nauthilus:problem:import-incomplete", title="The import is incomplete",
                          status=status, detail="Repeat it.")

        return report

    def test_export_prints_the_document_or_writes_it_for_its_owner(self):
        exported = self.answer(self.DOCUMENT)

        code, stdout, _, requests = self.run_command(["export", "--tenant", "acme"], exported)
        self.assertEqual((code, json.loads(stdout)), (0, self.DOCUMENT))
        self.assertEqual(requests, [("GET", self.CLIENTS + "-export?tenant=acme", None, None)])

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "clients.json"
            target.write_text("previous", encoding="utf-8")
            target.chmod(0o644)

            code, stdout, stderr, _ = self.run_command(["export", "--file", str(target)], exported)

            self.assertEqual((code, stdout, stderr), (0, f"wrote 2 managed clients to {target}\n", ""))
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.DOCUMENT)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual([entry.name for entry in Path(directory).iterdir()], ["clients.json"])

            # An answer that is no document is not written over the file.
            code, _, stderr, _ = self.run_command(["export", "--file", str(target)], self.answer({"clients": []}))
            self.assertEqual(code, 1)
            self.assertIn("no document of managed clients", stderr)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.DOCUMENT)

    def test_import_sends_the_document_from_a_file_or_standard_input(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "clients.json"
            source.write_text(json.dumps(self.DOCUMENT), encoding="utf-8")

            code, stdout, stderr, requests = self.run_command(
                ["import", str(source), "--prune", "--dry-run", "--tenant", "acme"], self.answer(self.report(created=2)))

        self.assertEqual((code, stderr, json.loads(stdout)["summary"]["created"]), (0, "", 2))
        self.assertEqual([(method, body) for method, _, body, _ in requests], [("POST", self.DOCUMENT)])
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(requests[0][1]).query),
                         {"tenant": ["acme"], "dry_run": ["true"], "prune": ["true"]})
        self.assertEqual(urllib.parse.urlsplit(requests[0][1]).path, "/api/v1/identity/oidc/clients-import")

        stdin = io.StringIO(json.dumps(self.DOCUMENT))
        code, _, _, requests = self.run_command(["import", "-"], self.answer(self.report(unchanged=2)), stdin=stdin)
        self.assertEqual((code, requests), (0, [("POST", self.CLIENTS + "-import", self.DOCUMENT, None)]))

    def test_import_sends_nothing_that_is_no_document(self):
        for text in ("{}", "[]", json.dumps({"identity": {"oidc": {"clients": None}}}), json.dumps({"clients": []})):
            with self.subTest(text=text):
                code, _, stderr, requests = self.run_command(["import", "-", "--prune"], stdin=io.StringIO(text))
                self.assertEqual((code, requests), (1, []))
                self.assertIn("identity.oidc.clients must be a list", stderr)

        # A key that is named twice means one thing to this client and another to the next reader: with the last
        # one kept, a bad merge that repeats the client list as an empty one would prune every client.
        twice = '{"identity": {"oidc": {"clients": [{"client_id": "app-one"}], "clients": []}}}'
        code, _, stderr, requests = self.run_command(["import", "-", "--prune"], stdin=io.StringIO(twice))
        self.assertEqual((code, requests), (1, []))
        self.assertIn("duplicate JSON key 'clients'", stderr)

        code, _, stderr, requests = self.run_command(["create", "--data", '{"client_id": "a", "client_id": "b"}'])
        self.assertEqual((code, requests), (1, []))
        self.assertIn("duplicate JSON key 'client_id'", stderr)

        problem = {"type": "urn:nauthilus:problem:invalid-client", "title": "The client breaks a rule", "status": 422,
                   "errors": [{"field": "identity.oidc.clients[1].redirect_uris", "detail": "must list 1 to 32 URIs"}]}
        code, stdout, stderr, _ = self.run_command(
            ["import", "-"], self.answer(problem, 422, content_type="application/problem+json"),
            stdin=io.StringIO(json.dumps(self.DOCUMENT)))
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("  identity.oidc.clients[1].redirect_uris: must list 1 to 32 URIs\n", stderr)

    def test_an_import_the_server_cuts_short_is_repeated_while_it_moves_on(self):
        short = self.answer(self.report(503, created=2, skipped=3), 503, headers={"retry-after": "2"})
        shorter = self.answer(self.report(503, unchanged=2, replaced=1, skipped=2), 503, headers={"retry-after": "900"})
        done = self.answer(self.report(unchanged=3, created=1, deleted=1))

        with patch.object(ADMIN.time, "sleep") as sleep:
            code, stdout, stderr, requests = self.run_command(
                ["import", "-", "--prune"], short, shorter, done, stdin=io.StringIO(json.dumps(self.DOCUMENT)))

        self.assertEqual((code, len(requests), json.loads(stdout)["complete"]), (0, 3, True))
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [2.0, ADMIN.MANAGED_IMPORT_MAX_PAUSE])
        self.assertIn("took 3 requests and 5 writes", stderr)

        # An import that is cut short without a single write is not repeated for ever.
        stuck = self.answer(self.report(503, skipped=2), 503)
        with patch.object(ADMIN.time, "sleep") as sleep:
            code, stdout, stderr, requests = self.run_command(
                ["import", "-"], stuck, stdin=io.StringIO(json.dumps(self.DOCUMENT)))

        self.assertEqual((code, len(requests), sleep.call_count), (ADMIN.EXIT_IMPORT_INCOMPLETE, 1, 0))
        self.assertIn("2 clients were not attempted", stderr)
        self.assertFalse(json.loads(stdout)["complete"])

    def test_an_import_that_leaves_a_client_failed_ends_with_its_exit_code(self):
        report = self.report(409, created=1, failed=1)
        report["clients"] = [
            {"client_id": "app-one", "outcome": "created", "revision": 7},
            {"client_id": "app-two", "outcome": "failed", "problem": {
                "type": "urn:nauthilus:problem:client-deleted", "title": "The identifier is not free yet",
                "status": 409, "free_at": "2026-12-15T12:15:00Z"}},
        ]

        with patch.object(ADMIN.time, "sleep") as sleep:
            code, stdout, stderr, requests = self.run_command(
                ["import", "-"], self.answer(report, 409, content_type="application/problem+json"),
                stdin=io.StringIO(json.dumps(self.DOCUMENT)))

        self.assertEqual((code, len(requests), sleep.call_count), (ADMIN.EXIT_IMPORT_INCOMPLETE, 1, 0))
        self.assertEqual(json.loads(stdout)["summary"]["failed"], 1)
        self.assertEqual(stderr, "error: the import is incomplete: Repeat it.\n"
                                 "  app-two: The identifier is not free yet; the identifier is free at 2026-12-15T12:15:00Z\n")

        # A large import with one such client still gets to the clients behind it before it says so.
        failed = {"client_id": "app-two", "outcome": "failed", "problem": {
            "type": "urn:nauthilus:problem:client-deleted", "title": "The identifier is not free yet", "status": 409}}
        cut, rest = self.report(409, created=2, failed=1, skipped=3), self.report(409, unchanged=2, created=3, failed=1)
        cut["clients"], rest["clients"] = [failed], [failed]

        with patch.object(ADMIN.time, "sleep") as sleep:
            code, _, stderr, requests = self.run_command(
                ["import", "-"], self.answer(cut, 409), self.answer(rest, 409), stdin=io.StringIO(json.dumps(self.DOCUMENT)))

        self.assertEqual((code, len(requests), sleep.call_count), (ADMIN.EXIT_IMPORT_INCOMPLETE, 2, 1))
        self.assertIn("continuing", stderr)
        self.assertEqual(stderr.count("app-two: The identifier is not free yet"), 1)

        # While the store is away the first client fails: that is no case for a silent repetition either.
        away = self.report(503, failed=1, skipped=1)
        code, _, _, requests = self.run_command(
            ["import", "-"], self.answer(away, 503), stdin=io.StringIO(json.dumps(self.DOCUMENT)))
        self.assertEqual((code, len(requests)), (ADMIN.EXIT_IMPORT_INCOMPLETE, 1))

        self.assertIn("9  incomplete", help_output(self, ["oidc", "clients", "import", "--help"]))

    def test_a_problem_names_its_fields(self):
        problem = {"type": "urn:nauthilus:problem:invalid-client", "title": "The client is not valid", "status": 422,
                   "detail": "The settings break the bounds of the tenant.",
                   "errors": [{"field": "redirect_uris[0]", "detail": "matches no allowed pattern"}]}
        refused = ADMIN.HTTPClientError("generic", 422, self.answer(problem, 422, content_type="application/problem+json"))

        code, _, stderr, _ = self.run_command(["create", "--data", json.dumps(self.SETTINGS)], refused)

        self.assertEqual(code, 1)
        self.assertEqual(stderr, "error: The client is not valid (HTTP 422, invalid-client): The settings break the "
                                 "bounds of the tenant.\n  redirect_uris[0]: matches no allowed pattern\n")

        deleted = {"type": "urn:nauthilus:problem:client-deleted", "title": "The identifier is not free yet",
                   "status": 409, "free_at": "2026-12-15T12:15:00Z"}
        code, _, stderr, _ = self.run_command(
            ["create", "--data", json.dumps(self.SETTINGS)], ADMIN.HTTPClientError("generic", 409, self.answer(deleted, 409)))
        self.assertIn("free at 2026-12-15T12:15:00Z", stderr)

        code, _, stderr, _ = self.run_command(["show", "x"], ADMIN.HTTPClientError("generic failure", 502, self.answer("bad", 502)))
        self.assertEqual((code, stderr), (1, "error: generic failure\n"))


class ManagedServiceProviderCommandTest(ManagedCommandHarness, unittest.TestCase):
    """Pin the requests of the managed SAML service provider commands: the entity ID goes into the query."""

    COMMAND = ("saml", "service-providers")
    COLLECTION = ADMIN.DEFAULT_URL + "/api/v1/identity/saml/service-providers"
    ONE = ADMIN.DEFAULT_URL + "/api/v1/identity/saml/service-provider"
    ENTITY_ID = "https://sp.example.test/saml/metadata"
    SETTINGS = {"acs_url": "https://sp.example.test/saml/acs"}

    def query(self, url):
        """Return the query of a request URL."""
        return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)

    def test_reads_name_the_service_provider_in_the_query(self):
        listed = self.answer({"service_providers": [{"entity_id": self.ENTITY_ID, "source": "managed"}]})
        code, stdout, _, requests = self.run_command(["list"], listed)
        self.assertEqual((code, json.loads(stdout)["service_providers"][0]["entity_id"]), (0, self.ENTITY_ID))
        self.assertEqual(urllib.parse.urlsplit(requests[0][1]).path, "/api/v1/identity/saml/service-providers")

        for command, path in (("show", ""), ("history", "/history")):
            with self.subTest(command=command):
                code, _, _, requests = self.run_command([command, self.ENTITY_ID, "--tenant", "acme"], self.answer({}))
                self.assertEqual((code, urllib.parse.urlsplit(requests[0][1]).path),
                                 (0, "/api/v1/identity/saml/service-provider" + path))
                self.assertEqual(self.query(requests[0][1]), {"entity_id": [self.ENTITY_ID], "tenant": ["acme"]})

    def test_writes_carry_the_entity_id_and_the_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "sp.pem"
            cert.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", encoding="utf-8")

            code, _, _, requests = self.run_command(
                ["create", self.ENTITY_ID, "--data", json.dumps(self.SETTINGS), "--cert-file", str(cert)],
                self.answer({"entity_id": self.ENTITY_ID}, 201))

        self.assertEqual(code, 0)
        self.assertEqual(requests, [("POST", self.COLLECTION, {**self.SETTINGS, "entity_id": self.ENTITY_ID,
                                                               "cert": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"},
                                     None)])

        read = self.answer({"entity_id": self.ENTITY_ID}, headers={"etag": '"7"'})
        code, _, _, requests = self.run_command(["replace", self.ENTITY_ID, "--data", json.dumps(self.SETTINGS)],
                                                read, self.answer({"entity_id": self.ENTITY_ID}))
        self.assertEqual(code, 0)
        self.assertEqual([(method, self.query(url), revision) for method, url, _, revision in requests], [
            ("GET", {"entity_id": [self.ENTITY_ID]}, None), ("PUT", {"entity_id": [self.ENTITY_ID]}, '"7"')])

        code, _, _, requests = self.run_command(["rollback", self.ENTITY_ID, "--to", "5", "--revision", "9"],
                                                self.answer({"entity_id": self.ENTITY_ID}))
        self.assertEqual((code, requests[0][2], requests[0][3]), (0, {"revision": 5}, '"9"'))
        self.assertEqual(urllib.parse.urlsplit(requests[0][1]).path, "/api/v1/identity/saml/service-provider/rollback")

        code, _, stderr, requests = self.run_command(["delete", "https://portal.example.test/saml/metadata"],
                                                     self.answer({"entity_id": "x", "source": "file"}))
        self.assertEqual((code, len(requests)), (1, 1))
        self.assertIn("service provider https://portal.example.test/saml/metadata is not a managed service provider", stderr)

    def test_documents_move_under_the_saml_list(self):
        document = {"identity": {"saml": {"service_providers": [{"entity_id": self.ENTITY_ID, **self.SETTINGS}]}}}

        code, stdout, _, requests = self.run_command(["export"], self.answer(document))
        self.assertEqual((code, json.loads(stdout), requests[0][1]), (0, document, self.COLLECTION + "-export"))

        code, _, stderr, requests = self.run_command(["import", "-"], stdin=io.StringIO(json.dumps({"identity": {}})))
        self.assertEqual((code, requests), (1, []))
        self.assertIn("identity.saml.service_providers must be a list", stderr)

        problem = {"type": "urn:nauthilus:problem:import-incomplete", "title": "The import is incomplete", "status": 409,
                   "service_providers": [{"entity_id": self.ENTITY_ID, "outcome": "failed",
                                          "problem": {"title": "The identifier is not free yet"}}],
                   "summary": {"failed": 1}, "complete": False}
        code, _, stderr, requests = self.run_command(
            ["import", "-", "--prune"], self.answer(problem, 409, content_type="application/problem+json"),
            stdin=io.StringIO(json.dumps(document)))
        self.assertEqual((code, requests[0][1]), (ADMIN.EXIT_IMPORT_INCOMPLETE, self.COLLECTION + "-import?prune=true"))
        self.assertIn(f"  {self.ENTITY_ID}: The identifier is not free yet", stderr)


class ManagedListCommandTest(ManagedCommandHarness, unittest.TestCase):
    """Pin the requests of the managed list commands: the name goes into the path, no tenant is named, and add and
    remove replace the list at the revision they read."""

    COMMAND = ("lists",)
    COLLECTION = ADMIN.DEFAULT_URL + "/api/v1/lists"
    ONE = COLLECTION + "/vip"

    def stored(self, kind="domains", elements=("example.com",), tag='"7"'):
        """Return the answer of a read of the list vip."""
        return self.answer({"name": "vip", "type": kind, "elements": list(elements)}, headers={"etag": tag})

    def test_create_and_replace_take_the_elements_from_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            elements = Path(directory) / "elements"
            elements.write_text("# relay domains\nexample.com\n\nexample.org\n", encoding="utf-8")

            code, _, _, requests = self.run_command(
                ["create", "vip", "--type", "domains", "--elements-file", str(elements)], self.answer({"name": "vip"}, 201))
            self.assertEqual((code, requests), (0, [("POST", self.COLLECTION, {
                "name": "vip", "type": "domains", "elements": ["example.com", "example.org"]}, None)]))

            code, _, _, requests = self.run_command(["create", "empty", "--type", "strings"], self.answer({}, 201))
            self.assertEqual((code, requests[0][2]), (0, {"name": "empty", "type": "strings", "elements": []}))

            code, _, _, requests = self.run_command(["replace", "vip", "--elements-file", str(elements)],
                                                    self.stored(), self.answer({"name": "vip"}))
            self.assertEqual((code, requests[1]), (0, ("PUT", self.ONE, {"elements": ["example.com", "example.org"]}, '"7"')))

        code, _, stderr, requests = self.run_command(["replace", "vip", "--description", "x"])
        self.assertEqual((code, requests), (1, []))
        self.assertIn("must name its elements", stderr)

        # Lists are global: no command of them names a tenant.
        with self.assertRaises(SystemExit) as usage, patch.object(ADMIN.sys, "stderr", io.StringIO()):
            self.run_command(["list", "--tenant", "acme"])
        self.assertEqual(usage.exception.code, 2)

    def test_add_skips_elements_the_list_holds_in_another_spelling(self):
        code, _, stderr, requests = self.run_command(["add", "vip", "EXAMPLE.com.", "example.net"],
                                                     self.stored(), self.answer({"name": "vip"}))

        self.assertEqual(code, 0)
        self.assertEqual(requests, [("GET", self.ONE, None, None),
                                    ("PUT", self.ONE, {"elements": ["example.com", "example.net"]}, '"7"')])
        self.assertIn("EXAMPLE.com. is already an element of vip", stderr)

        code, _, _, requests = self.run_command(["add", "vip", "example.com"], self.stored())
        self.assertEqual((code, len(requests)), (0, 1))

    def test_remove_finds_networks_in_canonical_form(self):
        stored = self.stored("networks", ("192.0.2.0/24", "198.51.100.7", "2001:db8::1"))
        code, _, stderr, requests = self.run_command(
            ["remove", "vip", "192.0.2.9/24", "::ffff:198.51.100.7", "203.0.113.1", "--dry-run"], stored, self.answer({}))

        self.assertEqual(code, 0)
        self.assertEqual(requests[1], ("PUT", self.ONE + "?dry_run=true", {"elements": ["2001:db8::1"]}, '"7"'))
        self.assertIn("203.0.113.1 is not an element of vip", stderr)

        stored = self.stored("networks", ("192.0.2.0/24", "2001:db8::1"))
        code, _, _, requests = self.run_command(["remove", "vip", "::ffff:192.0.2.77/120"], stored, self.answer({}))
        self.assertEqual((code, requests[1][2]), (0, {"elements": ["2001:db8::1"]}))

    def test_a_change_of_another_caller_makes_add_read_again(self):
        mismatch = self.answer({"type": "urn:nauthilus:problem:revision-mismatch", "title": "Stale", "status": 412},
                               412, content_type="application/problem+json")

        code, _, _, requests = self.run_command(["add", "vip", "example.net"], self.stored(), mismatch,
                                                self.stored(elements=("example.com", "example.org"), tag='"8"'),
                                                self.answer({"name": "vip"}))
        self.assertEqual(code, 0)
        self.assertEqual(requests[3], ("PUT", self.ONE, {"elements": ["example.com", "example.org", "example.net"]}, '"8"'))

        code, _, stderr, requests = self.run_command(["add", "vip", "example.net", "--revision", "7"], self.stored(), mismatch)
        self.assertEqual((code, len(requests)), (1, 2))
        self.assertIn("revision-mismatch", stderr)

    def test_elements_the_server_refuses_match_nothing(self):
        stored = self.stored("networks", ("192.0.2.1", "192.0.2.0/24"))

        for element in ("::ffff:192.0.2.1%eth0", "192.0.2.0/255.255.255.0"):
            with self.subTest(element=element):
                code, _, stderr, requests = self.run_command(["remove", "vip", element], stored)
                self.assertEqual((code, len(requests)), (0, 1))
                self.assertIn(f"{element} is not an element of vip", stderr)

    def test_a_read_again_takes_the_description_of_the_new_revision(self):
        mismatch = self.answer({"type": "urn:nauthilus:problem:revision-mismatch", "title": "Stale", "status": 412},
                               412, content_type="application/problem+json")
        renamed = self.answer({"name": "vip", "type": "domains", "description": "Renamed", "elements": ["example.com"]},
                              headers={"etag": '"8"'})

        code, _, _, requests = self.run_command(["add", "vip", "example.net"], self.stored(), mismatch, renamed,
                                                self.answer({"name": "vip"}))
        self.assertEqual((code, requests[3]), (0, ("PUT", self.ONE, {
            "elements": ["example.com", "example.net"], "description": "Renamed"}, '"8"')))

    def test_add_and_remove_keep_the_description(self):
        stored = self.answer({"name": "vip", "type": "domains", "description": "Hosted domains", "elements": ["example.com"]},
                             headers={"etag": '"7"'})

        for change, element, elements in (("add", "example.net", ["example.com", "example.net"]),
                                          ("remove", "example.com", [])):
            with self.subTest(change=change):
                code, _, _, requests = self.run_command([change, "vip", element], stored, self.answer({"name": "vip"}))
                self.assertEqual((code, requests[1]), (0, ("PUT", self.ONE, {
                    "elements": elements, "description": "Hosted domains"}, '"7"')))

    def test_standard_input_carries_either_the_settings_or_the_elements(self):
        code, _, stderr, requests = self.run_command(["replace", "vip", "--data-file", "-", "--elements-file", "-"],
                                                     stdin=io.StringIO('{"elements":["alice"]}'))
        self.assertEqual((code, requests), (1, []))
        self.assertIn("standard input cannot carry both", stderr)

    def test_documents_move_under_lists(self):
        document = {"lists": [{"name": "vip", "type": "strings", "elements": ["alice"]}]}

        code, stdout, _, requests = self.run_command(["export"], self.answer(document))
        self.assertEqual((code, json.loads(stdout), requests[0][1]), (0, document, self.COLLECTION + "-export"))

        code, _, stderr, requests = self.run_command(["import", "-"], stdin=io.StringIO("{}"))
        self.assertEqual((code, requests), (1, []))
        self.assertIn("lists must be a list", stderr)


class ClientSecretDigestCommandTest(unittest.TestCase):
    """Keep the digest helper local, exact about the bytes it hashes, and away from the argument list."""

    LINE_BREAK, SHAPE = "line break at the end", "presents another value"

    def run_digest(self, *arguments, stdin=b"", prompts=None, terminal=None, environment=None):
        """Run the digest command through main; any HTTP request or unexpected prompt fails the test. Standard
        input is a terminal when the test says so, and otherwise exactly when it supplies prompt answers."""
        standard_input = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
        standard_input.isatty = lambda: (prompts is not None) if terminal is None else terminal
        with hermetic_main(environment, side_effect=AssertionError("request sent")) as (stdout, stderr, _), \
                patch.object(ADMIN.getpass, "getpass", side_effect=prompts or ()) as prompt, \
                patch.object(ADMIN.sys, "stdin", standard_input):
            code = ADMIN.main(["oidc", "clients", "digest", *arguments])
        return code, stdout.getvalue(), stderr.getvalue(), prompt

    def run_digest_of_file(self, content: bytes):
        """Run the digest command on a file with the given content."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secret"
            path.write_bytes(content)
            return self.run_digest("--secret-file", str(path))

    def assert_notes(self, stderr: str, expected: tuple):
        """Require exactly the expected notes on stderr."""
        for note in (self.LINE_BREAK, self.SHAPE):
            self.assertEqual(note in stderr, note in expected, stderr)

    def test_a_prompted_secret_is_asked_twice_and_hashed_as_typed(self):
        cases = [(DIGEST_SECRET, DIGEST_VALUE, ()),
                 ("p\u00e4ssw\u00f6rt \u2713", digest_of("p\u00e4ssw\u00f6rt \u2713".encode("utf-8")), ()),
                 (" a b ", digest_of(b" a b "), (self.SHAPE,)),
                 ("a b\u00a0", digest_of("a b\u00a0".encode("utf-8")), (self.SHAPE,))]
        for secret, expected, notes in cases:
            with self.subTest(secret=secret):
                code, stdout, stderr, prompt = self.run_digest(prompts=[secret, secret])
                self.assertEqual((code, stdout), (0, expected + "\n"))
                self.assert_notes(stderr, notes)
                self.assertEqual(prompt.call_count, 2)

    def test_prompts_that_differ_print_no_digest(self):
        for repeated in (DIGEST_SECRET + "x", DIGEST_SECRET.upper(), DIGEST_SECRET + " "):
            with self.subTest(repeated=repeated):
                code, stdout, stderr, _ = self.run_digest(prompts=[DIGEST_SECRET, repeated])
                self.assertEqual((code, stdout, stderr), (1, "", "error: the two entries do not match\n"))

    def test_a_prompt_that_ends_without_an_answer_prints_no_traceback(self):
        for answers, expected in ((EOFError(), (1, "", "error: no secret entered\n")),
                                  ([DIGEST_SECRET, EOFError()], (1, "", "error: no secret entered\n")),
                                  (KeyboardInterrupt(), (130, "", "error: interrupted\n"))):
            with self.subTest(answers=answers):
                code, stdout, stderr, _ = self.run_digest(prompts=answers)
                self.assertEqual((code, stdout, stderr), expected)

    def test_a_file_and_standard_input_are_hashed_without_their_final_line_break(self):
        secret = DIGEST_SECRET.encode()
        cases = [
            (secret, DIGEST_VALUE, ()),
            (secret + b"\n", DIGEST_VALUE, (self.LINE_BREAK,)),
            (secret + b"\r\n", DIGEST_VALUE, (self.LINE_BREAK,)),
            (b"secret\n\n", digest_of(b"secret\n"), (self.LINE_BREAK, self.SHAPE)),
            (b"first\nsecond\n", digest_of(b"first\nsecond"), (self.LINE_BREAK, self.SHAPE)),
            (b"secret\r", digest_of(b"secret\r"), (self.SHAPE,)),
            (b" secret", digest_of(b" secret"), (self.SHAPE,)),
            (b"secret \n", digest_of(b"secret "), (self.LINE_BREAK, self.SHAPE)),
            (b" ", digest_of(b" "), (self.SHAPE,)),
            (b"\xef\xbb\xbfsecret", digest_of(b"\xef\xbb\xbfsecret"), (self.SHAPE,)),
            (b"s\x00e\x00", digest_of(b"s\x00e\x00"), (self.SHAPE,)),
            (b"secret\x7f", digest_of(b"secret\x7f"), (self.SHAPE,)),
            (b"a b~!\xff\xfe", digest_of(b"a b~!\xff\xfe"), ()),
            (b"a\xc2\xa0b\xc3\xa4", digest_of(b"a\xc2\xa0b\xc3\xa4"), ()),
            (b"\xe3\x80\x80secret", digest_of(b"\xe3\x80\x80secret"), (self.SHAPE,)),
            (b"secret\xc2\x85", digest_of(b"secret\xc2\x85"), (self.SHAPE,)),
            (b"\xff secret \xff", digest_of(b"\xff secret \xff"), ()),
            (b"secret\xff ", digest_of(b"secret\xff "), (self.SHAPE,)),
        ]
        for content, expected, notes in cases:
            for source in ("file", "stdin"):
                with self.subTest(content=content, source=source):
                    if source == "file":
                        code, stdout, stderr, prompt = self.run_digest_of_file(content)
                    else:
                        code, stdout, stderr, prompt = self.run_digest("--secret-file", "-", stdin=content)
                    self.assertEqual((code, stdout), (0, expected + "\n"))
                    self.assert_notes(stderr, notes)
                    self.assertEqual(prompt.call_count, 0)

    def test_without_a_terminal_the_command_does_not_prompt(self):
        code, stdout, stderr, prompt = self.run_digest(stdin=DIGEST_SECRET.encode() + b"\n")
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("--secret-file -", stderr)
        self.assertEqual(prompt.call_count, 0)

    def test_standard_input_on_a_terminal_is_refused_because_it_would_show_the_secret(self):
        code, stdout, stderr, prompt = self.run_digest("--secret-file", "-", stdin=DIGEST_SECRET.encode(),
                                                       terminal=True)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("standard input is a terminal", stderr)
        self.assertEqual(prompt.call_count, 0)

    def test_a_file_that_is_a_terminal_is_refused_unread(self):
        class Terminal(io.BytesIO):
            """A device such as /dev/tty: a terminal, which must not be read."""

            def isatty(self):
                return True

            def read(self, *_):
                raise AssertionError("terminal read")

        device = Terminal(DIGEST_SECRET.encode())
        with patch.object(ADMIN, "open", create=True, return_value=device):
            code, stdout, stderr, _ = self.run_digest("--secret-file", "/dev/tty")
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("/dev/tty is a terminal", stderr)
        self.assertTrue(device.closed)

    def test_an_empty_secret_has_no_digest(self):
        for content in (b"", b"\n", b"\r\n"):
            with self.subTest(content=content):
                code, stdout, stderr, _ = self.run_digest_of_file(content)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn("empty", stderr)

        code, stdout, stderr, prompt = self.run_digest(prompts=[""])
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("empty", stderr)
        self.assertEqual(prompt.call_count, 1)

    def test_a_file_that_cannot_be_read_is_a_plain_error(self):
        with tempfile.TemporaryDirectory() as directory:
            for path in (Path(directory) / "missing", Path(directory)):
                with self.subTest(path=path):
                    code, stdout, stderr, _ = self.run_digest("--secret-file", str(path))
                    self.assertEqual((code, stdout), (1, ""))
                    self.assertTrue(stderr.startswith("error: "), stderr)
                    self.assertEqual(stderr.count("\n"), 1, stderr)

    def test_the_command_does_not_read_the_management_configuration(self):
        environment = {"NAUTHILUS_ENV_FILE": "/nonexistent/env", "NAUTHILUS_CLIENT_SECRET_FILE": "/nonexistent/secret",
                       "NAUTHILUS_TIMEOUT": "not-a-number"}
        code, stdout, stderr, _ = self.run_digest(prompts=[DIGEST_SECRET, DIGEST_SECRET], environment=environment)
        self.assertEqual((code, stdout, stderr), (0, DIGEST_VALUE + "\n", ""))

    def test_an_interrupted_process_dies_by_the_signal_so_that_a_shell_loop_stops(self):
        for status, signalled in ((ADMIN.EXIT_INTERRUPTED, True), (ADMIN.EXIT_FAILURE, False), (ADMIN.EXIT_OK, False)):
            with self.subTest(status=status), patch.object(ADMIN.signal, "signal") as handler, \
                    patch.object(ADMIN.os, "kill") as kill, self.assertRaises(SystemExit) as raised:
                ADMIN.exit_process(status)
            self.assertEqual(raised.exception.code, status)
            self.assertEqual(kill.called, signalled)
            if signalled:
                handler.assert_called_once_with(ADMIN.signal.SIGINT, ADMIN.signal.SIG_DFL)
                kill.assert_called_once_with(ADMIN.os.getpid(), ADMIN.signal.SIGINT)

    def test_the_secret_is_never_an_argument(self):
        for arguments in ((DIGEST_SECRET,), ("--secret", DIGEST_SECRET), ("--secret=" + DIGEST_SECRET,),
                          ("--secret-f", DIGEST_SECRET)):
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit) as raised:
                self.run_digest(*arguments)
            self.assertEqual(raised.exception.code, 2)

    def test_help_names_the_key_and_the_sources(self):
        text = " ".join(help_output(self, ["oidc", "clients", "digest", "--help"]).split())
        for expected in ("client_secret_digest", "--secret-file", "standard input"):
            self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()
