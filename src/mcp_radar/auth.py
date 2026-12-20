"""OAuth 2.1 native public-client login for MCP (2025-11-25 metadata)."""

import base64
import hashlib
import json
import os
import re
import secrets
import tempfile
import time
import webbrowser
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import ProxyHandler, Request, build_opener

from . import __version__
from .remote import NoRedirects, _endpoint

LIMIT = 256 * 1024


def resource_uri(url):
    parts = urlsplit(_endpoint(url))
    if urlsplit(url).query:
        raise ValueError("OAuth resources require a URL without a query")
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path, "", ""))


def _origin(url):
    parsed = urlsplit(url)
    return (
        parsed.scheme,
        parsed.hostname,
        parsed.port or (443 if parsed.scheme == "https" else 80),
    )


class OAuthError(PermissionError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _json_request(url, fields=None, *, as_json=False):
    _endpoint(url)
    data = None
    headers = {"Accept": "application/json"}
    if fields is not None:
        data = json.dumps(fields).encode() if as_json else urlencode(fields).encode()
        headers["Content-Type"] = (
            "application/json" if as_json else "application/x-www-form-urlencoded"
        )
    req = Request(url, data, headers)
    try:
        with build_opener(ProxyHandler({}), NoRedirects()).open(
            req, timeout=10
        ) as response:
            raw = response.read(LIMIT + 1)
    except HTTPError as exc:
        with exc:
            try:
                err = json.loads(exc.read(8192)).get("error")
            except (ValueError, UnicodeError, AttributeError, RecursionError):
                err = None
        if err == "invalid_grant":
            raise OAuthError("invalid_grant") from None
        raise OAuthError(f"OAuth endpoint returned HTTP {exc.code}") from None
    except (URLError, OSError):
        raise OAuthError("OAuth endpoint unavailable") from None
    if len(raw) > LIMIT:
        raise OAuthError("OAuth response too large")
    try:
        result = json.loads(raw)
    except (ValueError, RecursionError):
        raise OAuthError("Malformed OAuth metadata") from None
    if not isinstance(result, dict):
        raise OAuthError("Expected OAuth object")
    return result


def _challenge(resource):
    """An unauthenticated initialize request can advertise resource metadata in a 401."""
    request = Request(
        resource,
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-radar", "version": __version__},
                },
            }
        ).encode(),
        {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirects()).open(request, timeout=8):
            return None
    except HTTPError as exc:
        with exc:
            if exc.code == 401:
                header = exc.headers.get("WWW-Authenticate", "")
                match = re.search(
                    r'\bresource_metadata\s*=\s*"([^"]+)"', header, flags=re.IGNORECASE
                )
                if match:
                    address = match.group(1)
                    _endpoint(address)
                    if _origin(address) != _origin(resource):
                        raise OAuthError("Resource metadata outside endpoint origin")
                    return address
        return None
    except (URLError, OSError):
        raise OAuthError("Protected endpoint unavailable") from None


def discover(resource):
    resource = resource_uri(resource)
    parts = urlsplit(resource)
    base = f"{parts.scheme}://{parts.netloc}"
    locations = [
        base + "/.well-known/oauth-protected-resource" + parts.path.rstrip("/"),
        base + "/.well-known/oauth-protected-resource",
    ]
    advertised = _challenge(resource)
    if advertised:
        locations.insert(0, advertised)
    for url in dict.fromkeys(locations):
        try:
            metadata = _json_request(url)
            break
        except OAuthError as err:
            if err.reason != "OAuth endpoint returned HTTP 404":
                raise
    else:
        raise OAuthError("Protected resource metadata unavailable")
    if metadata.get("resource") != resource:
        raise OAuthError("Protected resource identifier mismatch")
    issuers = metadata.get("authorization_servers")
    if not isinstance(issuers, list) or not issuers or not isinstance(issuers[0], str):
        raise OAuthError("Missing authorization server")
    issuer = issuers[0]
    _endpoint(issuer)
    if parts.scheme == "https" and urlsplit(issuer).scheme != "https":
        raise OAuthError("Insecure authorization server")
    parsed = urlsplit(issuer)
    if parsed.query:
        raise OAuthError("Invalid issuer identifier")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    for url in dict.fromkeys(
        [
            origin + "/.well-known/oauth-authorization-server" + path,
            origin + "/.well-known/openid-configuration" + path,
            issuer.rstrip("/") + "/.well-known/openid-configuration",
        ]
    ):
        try:
            server = _json_request(url)
            break
        except OAuthError as err:
            if err.reason != "OAuth endpoint returned HTTP 404":
                raise
    else:
        raise OAuthError("Authorization server metadata unavailable")
    if server.get("issuer") != issuer or "S256" not in server.get(
        "code_challenge_methods_supported", []
    ):
        raise OAuthError("Issuer mismatch or S256 unavailable")
    for key in ("authorization_endpoint", "token_endpoint", "registration_endpoint"):
        if key not in server and key == "registration_endpoint":
            continue
        value = server.get(key)
        if not isinstance(value, str):
            raise OAuthError("Missing OAuth endpoint")
        _endpoint(value)
        if _origin(value) != _origin(issuer):
            raise OAuthError("OAuth endpoint outside registered issuer origin")
    return metadata, server


@dataclass(repr=False)
class Credential:
    resource: str
    issuer: str
    client_id: str
    identity: str
    access_token: str = field(repr=False)
    expires_at: float = 0
    refresh_token: str | None = field(default=None, repr=False)

    def for_resource(self, target):
        if resource_uri(target) != self.resource:
            raise OAuthError("Credential is bound to a different resource")
        if self.expires_at and self.expires_at <= time.time():
            raise OAuthError("Credential expired; log in again")
        return self.access_token


def _keyring():
    try:
        import keyring

        backend = keyring.get_keyring()
        choices = getattr(backend, "backends", [backend])
        for candidate in choices:
            if type(candidate).__module__ in {
                "keyring.backends.macOS",
                "keyring.backends.Windows",
                "keyring.backends.SecretService",
                "keyring.backends.libsecret",
                "keyring.backends.kwallet",
            }:
                return candidate
    except (ImportError, RuntimeError):
        pass
    raise OAuthError("Native keyring unavailable; install keyring or use --auth memory")


def _tokens(resource, server, client_id, data, previous=None):
    record = _json_request(
        server["token_endpoint"], {**data, "client_id": client_id, "resource": resource}
    )
    token = record.get("access_token")
    if (
        not isinstance(token, str)
        or not token
        or len(token) > 16000
        or not token.isascii()
        or any(ord(c) < 33 or ord(c) > 126 for c in token)
        or str(record.get("token_type", "")).lower() != "bearer"
    ):
        raise OAuthError("Invalid bearer token response")
    expires = record.get("expires_in")
    if expires is not None and (
        type(expires) not in (int, float) or not 0 < expires < 10**10
    ):
        raise OAuthError("Invalid token lifetime")
    refresh = record.get("refresh_token", previous.refresh_token if previous else None)
    if refresh is not None and (not isinstance(refresh, str) or len(refresh) > 16000):
        raise OAuthError("Invalid refresh token response")
    identity = previous.identity if previous else secrets.token_hex(12)
    if previous and "scope" in record:
        # A rotated grant can expose a different set of tools.
        identity = secrets.token_hex(12)
    return Credential(
        resource,
        server["issuer"],
        client_id,
        identity,
        token,
        time.time() + expires if expires else 0,
        refresh,
    )


def _choose_client(server, redirect, client_id, metadata_url):
    if client_id:
        return client_id
    if server.get("client_id_metadata_document_supported") is True and metadata_url:
        url = urlsplit(metadata_url)
        if url.scheme != "https" or not url.path.strip("/") or url.query:
            raise OAuthError("CIMD requires an HTTPS URL with a path")
        document = _json_request(metadata_url)
        if document.get("client_id") != metadata_url or not document.get("client_name"):
            raise OAuthError("Client metadata identity mismatch")
        if not any(
            _matches_loopback(uri, redirect)
            for uri in document.get("redirect_uris", [])
            if isinstance(uri, str)
        ):
            raise OAuthError("Callback missing from client metadata")
        return metadata_url
    if "registration_endpoint" in server:
        registered = _json_request(
            server["registration_endpoint"],
            {
                "client_name": "MCPRADAR",
                "redirect_uris": [redirect],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
            as_json=True,
        )
        if registered.get(
            "token_endpoint_auth_method", "none"
        ) != "none" or registered.get("redirect_uris") != [redirect]:
            raise OAuthError("Registration did not confirm the public loopback client")
        value = registered.get("client_id")
        if isinstance(value, str) and value:
            return value
        raise OAuthError("Registration did not provide a client_id")
    raise OAuthError("Provide --client-id or an issuer-supported --metadata-url")


def _matches_loopback(registered, redirect):
    a, b = urlsplit(registered), urlsplit(redirect)
    return (
        a.scheme == b.scheme
        and a.hostname == b.hostname == "127.0.0.1"
        and a.path == b.path
        and not (a.username or a.password or a.query or a.fragment)
    )


@contextmanager
def _lock(resource):
    # Private per-user runtime directory, including on multi-user Unix hosts.
    suffix = str(os.getuid()) if hasattr(os, "getuid") else "user"
    path = Path(tempfile.gettempdir()) / ("mcp-radar-auth-" + suffix)
    path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or (
        os.name == "posix"
        and (path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077)
    ):
        raise OAuthError("Private credential lock directory unavailable")
    with (path / hashlib.sha256(resource.encode()).hexdigest()).open("a+b") as lock:
        if os.name == "posix":
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        yield


def _save(store, cred):
    store.set_password("mcp-radar:oauth", cred.resource, json.dumps(vars(cred)))


def load_credential(url):
    resource = resource_uri(url)
    store = _keyring()
    with _lock(resource):
        raw = store.get_password("mcp-radar:oauth", resource)
        if not raw:
            raise OAuthError("No stored credential for endpoint")
        cred = Credential(**json.loads(raw))
        if cred.resource != resource:
            raise OAuthError("Credential resource mismatch")
        if cred.expires_at and cred.expires_at <= time.time() + 10:
            if not cred.refresh_token:
                store.delete_password("mcp-radar:oauth", resource)
                raise OAuthError("Credential expired; log in again")
            _, server = discover(resource)
            if server["issuer"] != cred.issuer:
                raise OAuthError("Issuer changed; log in again")
            try:
                cred = _tokens(
                    resource,
                    server,
                    cred.client_id,
                    {
                        "grant_type": "refresh_token",
                        "refresh_token": cred.refresh_token,
                    },
                    cred,
                )
            except OAuthError as error:
                if error.reason == "invalid_grant":
                    store.delete_password("mcp-radar:oauth", resource)
                raise
            _save(store, cred)
    return cred


def login(url, client_id=None, *, persist=True, metadata_url=None):
    resource = resource_uri(url)
    store = _keyring() if persist else None
    metadata, server = discover(resource)
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    result = {}

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            params = parse_qs(urlsplit(self.path).query)
            if (
                urlsplit(self.path).path != "/callback"
                or params.get("state") != [state]
                or self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
            ):
                self.send_error(400, "Invalid callback")
                return
            if "iss" in params and params["iss"] != [server["issuer"]]:
                self.send_error(400, "Invalid authorization server")
                return
            code = params.get("code", [])
            result["code"] = code[0] if len(code) == 1 else ""
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"Authorization received. Return to MCPRADAR.")

        def setup(self):
            self.request.settimeout(5)
            super().setup()

    with HTTPServer(("127.0.0.1", 0), Callback) as http:
        http.timeout = 1
        redirect = f"http://127.0.0.1:{http.server_port}/callback"
        client_id = _choose_client(server, redirect, client_id, metadata_url)
        query = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "resource": resource,
        }
        scopes = metadata.get("scopes_supported", [])
        if isinstance(scopes, list) and all(isinstance(scope, str) for scope in scopes):
            query["scope"] = " ".join(scopes)
        endpoint = server["authorization_endpoint"]
        if not webbrowser.open(
            endpoint + ("&" if "?" in endpoint else "?") + urlencode(query)
        ):
            raise OAuthError("System browser unavailable")
        deadline = time.monotonic() + 180
        while not result and time.monotonic() < deadline:
            http.handle_request()
    if not result.get("code"):
        raise OAuthError("Login cancelled or expired")
    cred = _tokens(
        resource,
        server,
        client_id,
        {
            "grant_type": "authorization_code",
            "code": result["code"],
            "code_verifier": verifier,
            "redirect_uri": redirect,
        },
    )
    if store:
        with _lock(resource):
            _save(store, cred)
    return cred
