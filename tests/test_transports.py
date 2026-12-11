import base64
import hashlib
import json
import os
from pathlib import Path
from queue import Queue, Empty
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

from mcp_radar.auth import (
    Credential,
    OAuthError,
    _choose_client,
    _tokens,
    discover,
    load_credential,
    login,
)
from mcp_radar.remote import audit_url, observe_endpoint
from mcp_radar.runtime import observe_runtime


class LegacyTests(unittest.TestCase):
    def test_dual_endpoint_and_outside_origin(self):
        messages = Queue()
        methods = []
        external = False

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                endpoint = (
                    "https://elsewhere.invalid/messages"
                    if external
                    else "/messages?sid=fake"
                )
                self.wfile.write(f"event: endpoint\ndata: {endpoint}\n\n".encode())
                self.wfile.flush()
                if external:
                    return
                while True:
                    try:
                        body = messages.get(timeout=5)
                    except Empty:
                        return
                    self.wfile.write(
                        b"event: message\ndata: " + json.dumps(body).encode() + b"\n\n"
                    )
                    self.wfile.flush()
                    if body["id"] == 2:
                        return

            def do_POST(self):
                if self.path == "/sse":
                    self.send_error(405)
                    return
                rpc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                methods.append(rpc["method"])
                self.send_response(202)
                self.end_headers()
                if "id" in rpc:
                    result = (
                        {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}}
                        if rpc["method"] == "initialize"
                        else {
                            "tools": [
                                {
                                    "name": "hello",
                                    "description": "welcome",
                                    "inputSchema": {"type": "object"},
                                }
                            ]
                        }
                    )
                    messages.put({"jsonrpc": "2.0", "id": rpc["id"], "result": result})

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as srv:
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{srv.server_port}/sse"
                report = observe_endpoint(url, "sse")
                self.assertEqual(report["coverage"]["tools/list"], "complete")
                obj = report["details"]["objects"]["tools"][0]
                self.assertIn("description", obj["fieldDigests"])
                self.assertEqual(len(obj["declarationDigest"]), 64)
                self.assertEqual(
                    methods, ["initialize", "notifications/initialized", "tools/list"]
                )
                first_audit = audit_url(url)
                self.assertEqual(first_audit["source"]["transport"], "sse")
                self.assertEqual(
                    first_audit["details"]["transportAttempts"][0]["httpStatus"], 405
                )
                external = True
                report = observe_endpoint(url, "sse")
                self.assertEqual(
                    report["details"]["errors"]["initialize"]["reason"],
                    "message_endpoint_outside_origin",
                )
            finally:
                srv.shutdown()
                thread.join()


class AuthTests(unittest.TestCase):
    def test_registration_precedence_and_resource(self):
        server = {
            "issuer": "https://issuer.test",
            "token_endpoint": "https://issuer.test/token",
            "client_id_metadata_document_supported": True,
            "registration_endpoint": "https://issuer.test/reg",
        }
        cb = "http://127.0.0.1:5000/callback"
        cimd = "https://client.test/metadata"
        with patch("mcp_radar.auth._json_request") as post:
            self.assertEqual(_choose_client(server, cb, "known", cimd), "known")
            post.assert_not_called()
            post.return_value = {
                "client_name": "radar",
                "client_id": cimd,
                "redirect_uris": [cb],
            }
            self.assertEqual(_choose_client(server, cb, None, cimd), cimd)
            post.return_value = {"client_id": "dynamic", "redirect_uris": [cb]}
            self.assertEqual(_choose_client(server, cb, None, None), "dynamic")
            post.return_value = {
                "access_token": "fake-access",
                "refresh_token": "fake-refresh",
                "token_type": "bearer",
            }
            resource = "https://server.test/mcp"
            cred = _tokens(resource, server, "known", {"code": "fake"})
            self.assertEqual(post.call_args.args[1]["resource"], resource)
            self.assertEqual(cred.for_resource(resource), "fake-access")
            with self.assertRaises(OAuthError):
                cred.for_resource("https://server.test/other")
            self.assertNotIn("fake-access", repr(cred))

    def test_discovery_rejects_wrong_resource_and_issuer(self):
        with (
            patch("mcp_radar.auth._challenge", return_value=None),
            patch("mcp_radar.auth._json_request") as req,
        ):
            req.return_value = {"resource": "https://other.test"}
            with self.assertRaises(OAuthError):
                discover("https://host.test/mcp")
            req.side_effect = [
                {
                    "resource": "https://host.test/mcp",
                    "authorization_servers": ["https://issuer.test"],
                },
                {
                    "issuer": "https://wrong.test",
                    "code_challenge_methods_supported": ["S256"],
                },
            ]
            with self.assertRaises(OAuthError):
                discover("https://host.test/mcp")

    def test_memory_pkce_and_bearer_discovery_in_one_process(self):
        observed = {}

        class Provider(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, code, value, **headers):
                data = json.dumps(value).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/resource-metadata":
                    return self.reply(
                        200,
                        {"resource": base + "/mcp", "authorization_servers": [base]},
                    )
                self.reply(
                    200,
                    {
                        "issuer": base,
                        "code_challenge_methods_supported": ["S256"],
                        "authorization_endpoint": base + "/authorize",
                        "token_endpoint": base + "/token",
                    },
                )

            def do_POST(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/token":
                    observed["token"] = parse_qs(data.decode())
                    return self.reply(
                        200,
                        {
                            "access_token": "synthetic-memory-token",
                            "token_type": "Bearer",
                        },
                    )
                if self.headers.get("Authorization") != "Bearer synthetic-memory-token":
                    return self.reply(
                        401,
                        {},
                        **{
                            "WWW-Authenticate": 'Bearer resource_metadata="'
                            + base
                            + '/resource-metadata"'
                        },
                    )
                rpc = json.loads(data)
                if rpc["method"] == "notifications/initialized":
                    return self.reply(202, {})
                self.reply(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rpc["id"],
                        "result": {"capabilities": {}, "protocolVersion": "2025-11-25"},
                    },
                )

        with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
            base = f"http://127.0.0.1:{server.server_port}"
            endpoint = base + "/mcp"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def fake_browser(address):
                query = observed["auth"] = parse_qs(urlsplit(address).query)
                callback = (
                    query["redirect_uri"][0]
                    + "?"
                    + urlencode({"state": query["state"][0], "code": "one-time"})
                )

                def redirect_back():
                    with urlopen(callback, timeout=3) as result:
                        result.read()

                threading.Thread(target=redirect_back, daemon=True).start()
                return True

            try:
                with (
                    patch("mcp_radar.auth.webbrowser.open", side_effect=fake_browser),
                    patch("mcp_radar.auth._keyring") as store,
                ):
                    cred = login(endpoint, "preregistered", persist=False)
                    report = observe_endpoint(endpoint, credential=cred)
                    store.assert_not_called()
                self.assertEqual(report["coverage"]["initialize"], "complete")
                self.assertTrue(report["details"]["authorizationHeader"])
                self.assertNotIn("synthetic-memory-token", json.dumps(report))
                self.assertEqual(
                    observed["token"]["resource"], observed["auth"]["resource"]
                )
                verifier = observed["token"]["code_verifier"][0]
                challenge = (
                    base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                    .decode()
                    .rstrip("=")
                )
                self.assertEqual(observed["auth"]["code_challenge"], [challenge])
            finally:
                server.shutdown()
                thread.join()

    def test_rotated_token_is_kept_in_secure_store_only(self):
        resource = "https://host.test/mcp"
        old = Credential(
            resource, "https://issuer.test", "public", "scope-key", "old", 1, "rotating"
        )
        with (
            patch("mcp_radar.auth._keyring") as store,
            patch("mcp_radar.auth.discover") as metadata,
            patch("mcp_radar.auth._json_request") as req,
        ):
            store.return_value.get_password.return_value = json.dumps(vars(old))
            metadata.return_value = (
                {},
                {"issuer": old.issuer, "token_endpoint": old.issuer + "/token"},
            )
            req.return_value = {
                "access_token": "new",
                "token_type": "Bearer",
                "refresh_token": "next",
            }
            self.assertEqual(load_credential(resource).for_resource(resource), "new")
            self.assertEqual(req.call_args.args[1]["refresh_token"], "rotating")
            new_record = json.loads(store.return_value.set_password.call_args.args[-1])
            self.assertEqual(new_record["refresh_token"], "next")
            req.side_effect = OAuthError("invalid_grant")
            with self.assertRaises(OAuthError):
                load_credential(resource)
            store.return_value.delete_password.assert_called_once()


class RuntimeTests(unittest.TestCase):
    def test_invalid_grants_and_absent_runner(self):
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder) / "fixture"
            f.write_bytes(b"fixture")
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            grant = {
                "digest": digest,
                "profile": "linux",
                "mode": "stdio",
                "revoked": False,
                "expiresAt": (
                    datetime.now(timezone.utc) + timedelta(minutes=10)
                ).isoformat(),
            }
            for change in (
                {},
                {"revoked": True},
                {"digest": "other"},
                {"mode": "runtime"},
                {"expiresAt": "2000-01-01T00:00:00+00:00"},
            ):
                with self.subTest(change=change), self.assertRaises(PermissionError):
                    observe_runtime(f, digest, "linux", "g", lambda _: grant | change)

    @unittest.skipUnless(os.name == "posix", "Unix runner protocol")
    def test_trusted_fixture_transport_requires_destruction_receipt(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            f = Path(folder) / "fixture"
            f.write_bytes(b"self-authored inert fixture")
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            grant = {
                "digest": digest,
                "profile": "linux-test",
                "mode": "stdio",
                "revoked": False,
                "expiresAt": (
                    datetime.now(timezone.utc) + timedelta(minutes=10)
                ).isoformat(),
            }
            path = str(Path(folder) / "runner.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
                srv.bind(path)
                os.chmod(path, 0o600)
                srv.listen(1)
                error = []

                def mock_service():
                    try:
                        conn, _ = srv.accept()
                        with conn, conn.makefile("rwb") as stream:

                            def send(data):
                                stream.write(json.dumps(data).encode() + b"\n")
                                stream.flush()

                            msg = json.loads(stream.readline())
                            run = msg["runId"]
                            send(
                                {
                                    "type": "ready",
                                    "runId": run,
                                    "isolation": "disposable-vm",
                                    "hostMounts": False,
                                    "realCredentials": False,
                                    "watchdog": True,
                                    "egress": "controlled",
                                }
                            )
                            assert stream.read(msg["size"]) == f.read_bytes()
                            assert json.loads(stream.readline())["type"] == "start"
                            assert json.loads(stream.readline())["type"] == "heartbeat"
                            send(
                                {
                                    "type": "result",
                                    "sha256": digest,
                                    "runId": run,
                                    "coverage": "complete",
                                    "objects": {
                                        "tools": [
                                            {
                                                "name": "test",
                                                "evidence": "guest#tools/0",
                                            }
                                        ]
                                    },
                                }
                            )
                            send({"type": "destroyed", "runId": run})
                    except Exception as exc:
                        error.append(exc)

                thread = threading.Thread(target=mock_service, daemon=True)
                thread.start()
                out = observe_runtime(
                    f, digest, "linux-test", "g", lambda _: grant, runner_socket=path
                )
                thread.join(timeout=3)
                self.assertEqual(error, [])
                self.assertTrue(out["details"]["destroyed"])
                self.assertEqual(out["source"]["sha256"], digest)
