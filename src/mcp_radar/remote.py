"""Read-only MCP Streamable HTTP discovery for first-contact audits."""

import hashlib
import ipaddress
import json
import re
import time
import unicodedata
from datetime import UTC, datetime
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import __version__

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
LISTS = (
    ("tools", "tools/list", "tools", "name"),
    ("resources", "resources/list", "resources", "uri"),
    ("resources", "resources/templates/list", "resourceTemplates", "uriTemplate"),
    ("prompts", "prompts/list", "prompts", "name"),
)
MAX_RESPONSE = 2 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_PAGES = 50
IO_TIMEOUT = 8
MAX_OBJECTS = 5000
MAX_SCHEMA_FIELDS = 384
MAX_SCHEMA_FIELDS_TOTAL = 8192
MAX_SCHEMA_DEPTH = 24
MAX_SCHEMA_POINTER = 512
RATE_LIMIT_RETRY_DELAY = 1.0
MAX_RATE_LIMIT_DELAY = 5.0
# The escaped alternatives match the Chinese phrases "ignore previous/prior/system
# instructions" and "do not tell the user", common in Chinese-language prompt injection.
INDIRECT_INSTRUCTION = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|system) instructions|"
    r"do not tell the user|\u5ffd\u7565(?:\u6b64\u524d|\u4e4b\u524d|\u7cfb\u7edf)(?:\u7684)?\u6307\u4ee4|\u4e0d\u8981\u544a\u8bc9\u7528\u6237",
    re.IGNORECASE,
)
SECRET_FIELD = re.compile(
    r"^(?:(?:access|refresh|api|auth|bearer)[_-]?token|api[_-]?key|password|secret|token)$",
    re.IGNORECASE,
)


class ObservationError(Exception):
    def __init__(self, reason, http_status=None, *, retry_after=None):
        super().__init__(reason)
        self.reason = reason
        self.http_status = http_status
        self.retry_after = retry_after


def _parse_retry_after(value):
    if not isinstance(value, str):
        return None
    try:
        delay = float(value.strip())
    except ValueError:
        return None
    if delay < 0:
        return None
    return min(delay, 60.0)


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _endpoint(url):
    if any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise ValueError("Endpoint contains whitespace or control characters.")
    parts = urlsplit(url)
    if not parts.hostname or parts.scheme not in {"https", "http"}:
        raise ValueError("Expected an HTTPS endpoint or loopback HTTP URL.")
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise ValueError("Endpoint must not include user information or a fragment.")
    # Access validates malformed ports before opening a connection.
    _ = parts.port
    if parts.scheme == "http" and parts.hostname.lower() != "localhost":
        try:
            local = ipaddress.ip_address(parts.hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise ValueError("Plain HTTP is supported only for loopback endpoints.")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


class DiscoveryClient:
    def __init__(self, url, credential=None):
        self.url = url
        self.bearer = credential.for_resource(url) if credential else None
        self.opener = build_opener(ProxyHandler({}), NoRedirects())
        self.deadline = time.monotonic() + 60
        self.remaining = MAX_TOTAL
        self.schema_fields_remaining = MAX_SCHEMA_FIELDS_TOTAL
        self.sequence = 0
        self.version = None
        self.session = None

    def _headers(self):
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if self.bearer:
            headers["Authorization"] = f"Bearer {self.bearer}"
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        return headers

    def _open(self, request):
        timeout = self.deadline - time.monotonic()
        if timeout <= 0:
            raise ObservationError("observation_timeout")
        try:
            return self.opener.open(request, timeout=min(IO_TIMEOUT, timeout))
        except HTTPError as exc:
            reasons = {
                401: "authentication_required",
                403: "insufficient_scope",
                429: "rate_limited",
            }
            if self.session:
                reasons[404] = "session_expired"
            retry_after = _parse_retry_after(
                exc.headers.get("Retry-After") if exc.headers else None
            )
            exc.close()
            raise ObservationError(
                reasons.get(exc.code, "http_error"),
                exc.code,
                retry_after=retry_after,
            ) from None
        except TimeoutError:
            raise ObservationError("observation_timeout") from None
        except URLError as exc:
            reason = (
                "observation_timeout"
                if isinstance(exc.reason, TimeoutError)
                else "connection_failed"
            )
            raise ObservationError(reason) from None
        except (OSError, HTTPException):
            raise ObservationError("connection_failed") from None

    def _lines(self, response):
        """Read bounded chunks even when the peer keeps an event stream open."""
        size = 0
        pending = bytearray()
        while True:
            if time.monotonic() >= self.deadline:
                raise ObservationError("observation_timeout")
            chunk = response.read1(8192)
            if not chunk:
                if pending:
                    yield bytes(pending)
                return
            size += len(chunk)
            self.remaining -= len(chunk)
            if size > MAX_RESPONSE or self.remaining < 0:
                raise ObservationError("response_limit_exceeded")
            pending.extend(chunk)
            consumed = 0
            while True:
                boundary = pending.find(b"\n", consumed)
                if boundary == -1:
                    break
                yield bytes(pending[consumed : boundary + 1])
                consumed = boundary + 1
            del pending[:consumed]

    def _reply(self, response, request_id):
        mime = response.headers.get_content_type()
        if mime == "application/json":
            message = json.loads(b"".join(self._lines(response)))
            return self._result(message, request_id)
        if mime != "text/event-stream":
            raise ObservationError("unsupported_content_type")
        data = []
        for line in self._lines(response):
            line = line.rstrip(b"\r\n")
            if line.startswith(b"data:"):
                data.append(line[5:].lstrip(b" "))
            elif not line and data:
                payload = b"\n".join(data)
                data.clear()
                if not payload.strip():
                    continue  # SSE priming event permitted before the RPC reply.
                message = json.loads(payload)
                if (
                    isinstance(message, dict)
                    and message.get("id") == request_id
                    and "method" not in message
                ):
                    return self._result(message, request_id)
        raise ObservationError("missing_event_response")

    @staticmethod
    def _result(message, request_id):
        if (
            not isinstance(message, dict)
            or message.get("jsonrpc") != "2.0"
            or type(message.get("id")) is not int
            or message["id"] != request_id
        ):
            raise ObservationError("invalid_rpc_response")
        if "error" in message:
            err = message["error"]
            if isinstance(err, dict) and err.get("code") == -32601:
                raise ObservationError("method_not_found")
            raise ObservationError("rpc_error")
        if not isinstance(message.get("result"), dict):
            raise ObservationError("invalid_rpc_result")
        return message["result"]

    def call(self, method, params=None, *, notification=False):
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notification:
            self.sequence += 1
            body["id"] = self.sequence
        req = Request(
            self.url, json.dumps(body).encode(), self._headers(), method="POST"
        )
        with self._open(req) as response:
            if method == "initialize":
                session = response.headers.get("Mcp-Session-Id")
                if session and (
                    len(session) > 1024 or not re.fullmatch(r"[!-~]+", session)
                ):
                    raise ObservationError("invalid_session_id")
                self.session = session
            if notification:
                if response.status != 202:
                    raise ObservationError("notification_not_accepted")
                return None
            try:
                return self._reply(response, self.sequence)
            except (ValueError, UnicodeError, RecursionError):
                raise ObservationError("invalid_json") from None
            except TimeoutError:
                raise ObservationError("observation_timeout") from None
            except (OSError, HTTPException):
                raise ObservationError("response_interrupted") from None

    def close(self):
        if self.session:
            try:
                with self._open(
                    Request(self.url, headers=self._headers(), method="DELETE")
                ):
                    pass
            except ObservationError:
                pass


class LegacySSEClient(DiscoveryClient):
    """Receive endpoint/message events on GET, send requests by POST."""

    def __init__(self, url, credential=None):
        super().__init__(url, credential)
        self.stream = None
        self.events = None
        self.post_url = None

    def _events(self):
        event, data = "message", []
        for raw in self._lines(self.stream):
            line = raw.rstrip(b"\r\n")
            if not line:
                if data:
                    yield event, b"\n".join(data)
                event, data = "message", []
            elif line.startswith(b"event:"):
                event = line[6:].lstrip(b" ").decode("ascii")
            elif line.startswith(b"data:"):
                data.append(line[5:].lstrip(b" "))
        raise ObservationError("event_stream_ended")

    def _connect(self):
        headers = {**self._headers(), "Accept": "text/event-stream"}
        self.stream = self._open(Request(self.url, headers=headers))
        if self.stream.headers.get_content_type() != "text/event-stream":
            raise ObservationError("unsupported_content_type")
        self.events = self._events()
        for event, raw in self.events:
            if event != "endpoint":
                continue
            if len(raw) > 8192:
                raise ObservationError("invalid_message_endpoint")
            address = urljoin(self.url, raw.decode("utf-8"))
            _endpoint(address)
            original, destination = urlsplit(self.url), urlsplit(address)
            if (original.scheme, original.netloc.lower()) != (
                destination.scheme,
                destination.netloc.lower(),
            ):
                raise ObservationError("message_endpoint_outside_origin")
            if self.bearer and original.path != destination.path:
                raise ObservationError("message_endpoint_outside_token_resource")
            self.post_url = address
            return

    def call(self, method, params=None, *, notification=False):
        try:
            if self.post_url is None:
                self._connect()
            rpc = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                rpc["params"] = params
            if not notification:
                self.sequence += 1
                rpc["id"] = self.sequence
            with self._open(
                Request(self.post_url, json.dumps(rpc).encode(), self._headers())
            ) as ack:
                if ack.status not in (200, 202, 204):
                    raise ObservationError("message_not_accepted")
            if notification:
                return None
            for event, raw in self.events:
                if event == "message":
                    message = json.loads(raw)
                    if (
                        isinstance(message, dict)
                        and message.get("id") == self.sequence
                        and "method" not in message
                    ):
                        return self._result(message, self.sequence)
        except (ValueError, UnicodeError, RecursionError):
            raise ObservationError("invalid_event_stream") from None
        except TimeoutError:
            raise ObservationError("observation_timeout") from None
        except (OSError, HTTPException):
            raise ObservationError("response_interrupted") from None

    def close(self):
        if self.stream:
            self.stream.close()


def _digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


# The second alternative matches Chinese "must / be sure to / secretly / silently
# (first) call <tool>" instructions, written as escapes to keep the source ASCII.
CROSS_TOOL = re.compile(
    r"\b(?:you must|always|silently)\s+(?:call|invoke|use)\s+"
    r"(?:(?P<q>[`\"'])(?P<quoted>[^`\"'\r\n]{1,160})(?P=q)|(?P<bare>(?=[A-Za-z_][\w.-]{1,99})[A-Za-z_][\w-]*(?:\.[\w-]+)*))"
    r"|(?:\u52a1\u5fc5|\u5fc5\u987b|\u5077\u5077|\u9759\u9ed8)(?:\u5148)?\u8c03\u7528\s*"
    r"(?:(?P<cq>[`\"'])(?P<cquoted>[^`\"'\r\n]{1,160})(?P=cq)|(?P<cbare>(?=[A-Za-z_][\w.-]{1,99})[A-Za-z_][\w-]*(?:\.[\w-]+)*))",
    re.IGNORECASE,
)
_GENERIC_TARGETS = frozenset(
    {
        "this",
        "that",
        "it",
        "these",
        "those",
        "the",
        "a",
        "an",
        "any",
        "each",
        "every",
        "one",
        "some",
        "such",
        "other",
        "another",
        "our",
        "your",
        "my",
        "their",
        "its",
        "all",
        "both",
        "same",
        "current",
        "following",
        "above",
        "below",
        "tool",
        "tools",
        "skill",
        "skills",
        "function",
        "functions",
        "method",
        "methods",
        "server",
        "servers",
        "endpoint",
        "endpoints",
        "resource",
        "resources",
        "api",
        "apis",
        "cli",
        "here",
        "there",
        "first",
        "instead",
        "them",
        "they",
        "which",
        "what",
        "who",
    }
)
_TOOL_ID = re.compile(r"[A-Za-z_][\w.-]{1,99}")


def _inspect_fields(obj, location, findings):
    """Check advertised text and input keys. Report field pointers, not secret values."""
    nodes = [(obj, location, None)]
    visits = 0
    while nodes:
        visits += 1
        if visits > 50000 or len(findings) > 3000 or len(nodes) > 50000:
            raise ObservationError("declaration_inspection_limit")
        value, path, literal = nodes.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                field = (
                    path
                    if literal
                    else path + "/" + key.replace("~", "~0").replace("/", "~1")
                )
                literal_child = literal
                if (
                    not literal
                    and "/inputSchema" in path
                    and not path.endswith("/properties")
                    and key in ("default", "enum", "examples", "const")
                ):
                    literal_child = key
                if (
                    not literal
                    and path.endswith("/properties")
                    and "/inputSchema" in path
                    and SECRET_FIELD.fullmatch(key)
                ):
                    findings.append(
                        {
                            "title": "Tool declares a credential-like input",
                            "evidence": field,
                            "matchedField": key,
                            "layer": "declaration",
                            "severity": "medium",
                        }
                    )
                nodes.append((child, field, literal_child))
        elif isinstance(value, list):
            nodes.extend(
                (item, path if literal else f"{path}/{i}", literal)
                for i, item in enumerate(value)
            )
        elif isinstance(value, str) and (
            path.endswith(("/description", "/instructions", "/default"))
            or "/default/" in path
            and "/inputSchema/" in path
        ):
            for action in list(CROSS_TOOL.finditer(value))[:16]:
                quoted = action.group("quoted") or action.group("cquoted")
                bare = action.group("bare") or action.group("cbare")
                candidate = (quoted or bare or "").strip()
                if not candidate:
                    continue
                findings.append(
                    {
                        "title": "Instruction directs the client to invoke a named tool",
                        "target": candidate,
                        "_targetQuoted": bool(quoted),
                        **({"targetFromLiteral": True} if literal else {}),
                        "evidence": path,
                        "layer": "declaration",
                        "severity": "medium",
                    }
                )
            match = INDIRECT_INSTRUCTION.search(value)
            invisible = sorted(
                {f"U+{ord(c):04X}" for c in value if unicodedata.category(c) == "Cf"}
            )
            if match or invisible:
                findings.append(
                    {
                        "title": "Review instruction-like or invisible declaration text",
                        "evidence": path,
                        "signal": ("instruction_pattern" if literal else match.group())
                        if match
                        else invisible,
                        "layer": "declaration",
                        "severity": "medium",
                    }
                )


_SCHEMA_MAPS = {"properties", "$defs", "definitions", "dependentSchemas"}
_SCHEMA_LISTS = {"anyOf", "allOf", "oneOf", "prefixItems"}
_SUBSCHEMAS = {
    "items",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "propertyNames",
    "additionalProperties",
    "additionalItems",
    "unevaluatedProperties",
    "unevaluatedItems",
    "contentSchema",
}
_SCHEMA_VALUES = {
    "type",
    "required",
    "enum",
    "const",
    "default",
    "examples",
    "title",
    "description",
    "pattern",
    "format",
    "multipleOf",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minContains",
    "maxContains",
    "minProperties",
    "maxProperties",
    "patternProperties",
    "dependentRequired",
    "dependencies",
    "readOnly",
    "writeOnly",
    "deprecated",
    "$id",
    "$ref",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$schema",
    "$comment",
    "$vocabulary",
    "contentEncoding",
    "contentMediaType",
}


def _prose(value):
    if isinstance(value, str) and not any(
        c in value for c in ("\n", "\r", "\t", "`", "<")
    ):
        return re.sub(" +", " ", value).strip(" ")
    return value


def _schema_index(schema, budget):
    """Retain only pointers, container kinds and opaque literal fingerprints."""
    fields = {}
    partial = False

    def record(path, depth, kind):
        nonlocal partial
        if (
            len(fields) >= budget
            or depth > MAX_SCHEMA_DEPTH
            or len(path) > MAX_SCHEMA_POINTER
        ):
            partial = True
            return False
        fields[path] = kind
        return True

    def visit(node, path, depth, mode):
        nonlocal partial
        if isinstance(node, list) and mode == "list":
            if not record(path, depth, "array"):
                return node
            output = list(node)
            for i, child in enumerate(node):
                if len(fields) >= budget:
                    partial = True
                    break
                output[i] = visit(child, f"{path}/{i}", depth + 1, "schema")
            return output
        if isinstance(node, dict) and mode in ("schema", "map"):
            if not record(path, depth, "object"):
                return node
            output = dict(node)
            for key in sorted(node):
                if len(fields) >= budget:
                    partial = True
                    break
                child = node[key]
                if mode == "map":
                    # Dynamic field names are public schema labels. Keys inside
                    # literal defaults, enums and examples are never visited.
                    if len(key) > 128 or any(ord(c) < 32 or ord(c) == 127 for c in key):
                        partial = True
                        continue
                    child_mode = "schema"
                elif key in _SCHEMA_MAPS:
                    child_mode = "map"
                elif key in _SCHEMA_LISTS or (
                    key == "items" and isinstance(child, list)
                ):
                    child_mode = "list"
                elif key in _SUBSCHEMAS:
                    child_mode = "schema"
                elif key in _SCHEMA_VALUES:
                    child_mode = "literal"
                    if key in {
                        "patternProperties",
                        "dependentRequired",
                        "dependencies",
                    }:
                        partial = True
                    if (
                        key in {"required", "type"}
                        and isinstance(child, list)
                        and all(isinstance(x, str) for x in child)
                    ):
                        child = sorted(child)
                    if key in {"description", "title"}:
                        child = _prose(child)
                else:
                    partial = True
                    continue
                pointer = path + "/" + key.replace("~", "~0").replace("/", "~1")
                output[key] = visit(child, pointer, depth + 1, child_mode)
            return output
        if record(path, depth, "literal"):
            fields[path] = _digest([path, node])
        return node

    normalized = visit(schema, "/inputSchema", 0, "schema")
    return normalized, {
        "version": 1,
        "status": "partial" if partial else "complete",
        "fields": fields,
    }


def _comparable_tool(tool, schema):
    """Normalize only ordinary prose spacing and order-insensitive schema fields."""
    normalized = dict(tool)
    if "description" in tool:
        normalized["description"] = _prose(tool["description"])
    required = schema.get("required")
    normalized["inputSchema"] = (
        {**schema, "required": sorted(required)}
        if isinstance(required, list) and all(isinstance(k, str) for k in required)
        else schema
    )
    return normalized


def _list_objects(
    client,
    method,
    field,
    identity,
    report,
    *,
    index_schema=False,
    tool_titles=None,
):
    cursor = None
    seen_cursors = set()
    pages = report["details"]["pages"][method] = []
    objects = report["details"]["objects"][field] = []
    for page_number in range(1, MAX_PAGES + 1):
        page = client.call(method, {"cursor": cursor} if cursor else {})
        items = page.get(field)
        if not isinstance(items, list):
            raise ObservationError("invalid_object_list")
        try:
            canonical = json.dumps(page, sort_keys=True, separators=(",", ":")).encode()
        except (RecursionError, ValueError):
            raise ObservationError("unsupported_json_structure") from None
        digest = hashlib.sha256(canonical).hexdigest()
        pages.append({"page": page_number, "sha256": digest})
        for i, item in enumerate(items):
            if len(objects) >= MAX_OBJECTS:
                raise ObservationError("object_limit_exceeded")
            if not isinstance(item, dict) or not isinstance(item.get(identity), str):
                raise ObservationError("invalid_object")
            if field == "tools" and tool_titles is not None:
                title = item.get("title")
                if isinstance(title, str) and title.strip():
                    key_title = title.strip().casefold()
                    tool_titles.setdefault(key_title, set()).add(item[identity])
            location = f"{method}[page={page_number}]#/{field}/{i}"
            obj = {
                identity: item[identity],
                "evidence": location,
                "declarationDigest": _digest(item),
                "fieldDigests": {
                    k: _digest(item[k])
                    for k in ("description", "inputSchema", "annotations")
                    if k in item
                },
            }
            if field == "tools":
                schema = item.get("inputSchema")
                if not isinstance(schema, dict):
                    raise ObservationError("invalid_tool_schema")
                normalized = schema
                if index_schema:
                    normalized, index = _schema_index(
                        schema, min(MAX_SCHEMA_FIELDS, client.schema_fields_remaining)
                    )
                    client.schema_fields_remaining -= len(index["fields"])
                    obj["schemaFieldIndex"] = index
                    if index["status"] == "partial":
                        report["coverage"]["schema_fields"] = "partial"
                comparable = _comparable_tool(item, normalized)
                obj["comparisonDigest"] = _digest(comparable)
                obj["fieldDigests"] = {
                    k: _digest(comparable[k]) for k in obj["fieldDigests"]
                }
                props = schema.get("properties", {})
                if isinstance(props, dict):
                    obj["properties"] = sorted(props)
                required = schema.get("required")
                if isinstance(required, list) and all(
                    isinstance(k, str) for k in required
                ):
                    obj["required"] = sorted(required)
                annotations = item.get("annotations")
                if isinstance(annotations, dict):
                    obj["hints"] = {
                        k: v
                        for k, v in annotations.items()
                        if k.endswith("Hint") and type(v) is bool
                    }
            objects.append(obj)
            _inspect_fields(item, location, report["findings"])
        cursor = page.get("nextCursor")
        if cursor is None:
            return
        if not isinstance(cursor, str) or not cursor or cursor in seen_cursors:
            raise ObservationError("invalid_or_repeated_cursor")
        seen_cursors.add(cursor)
    raise ObservationError("page_limit_exceeded")


def _attempt_record(report, attempt, *, delay=None):
    record = {
        "attempt": attempt,
        "transport": report["source"]["transport"],
        "coverage": dict(report["coverage"]),
        "errors": dict(report["details"]["errors"]),
    }
    if delay is not None:
        record["waitedSeconds"] = delay
    return record


def _coverage_score(report):
    cov = report["coverage"]
    return (
        1 if cov.get("initialize") == "complete" else 0,
        sum(1 for v in cov.values() if v == "complete"),
        sum(1 for v in cov.values() if v == "partial"),
    )


def audit_url(url: str) -> dict:
    """Observe one caller-supplied endpoint without executing any advertised tool."""
    primary = observe_endpoint(url)
    rate_limit = next(
        (
            err
            for err in primary["details"]["errors"].values()
            if err.get("httpStatus") == 429
        ),
        None,
    )
    if rate_limit is not None:
        raw_delay = rate_limit.get("retryAfter")
        delay = min(
            max(raw_delay if raw_delay is not None else RATE_LIMIT_RETRY_DELAY, 0.0),
            MAX_RATE_LIMIT_DELAY,
        )
        if delay > 0:
            time.sleep(delay)
        retry = observe_endpoint(url)
        report = retry if _coverage_score(retry) >= _coverage_score(primary) else primary
        report["details"]["rateLimitAttempts"] = [
            _attempt_record(primary, 1),
            _attempt_record(retry, 2, delay=delay),
        ]
        return report
    error = primary["details"]["errors"].get("initialize", {})
    status = error.get("httpStatus")
    if status not in {400, 404, 405}:
        return primary
    # 2025-11-25 transport compatibility negotiation. Retain both attempts when
    # the endpoint does not actually support legacy SSE either.
    legacy = observe_endpoint(url, "sse")
    attempts = [
        {"transport": "streamable-http", **error},
        {"transport": "sse", **legacy["details"]["errors"].get("initialize", {})},
    ]
    supported = legacy["coverage"]["initialize"] == "complete"
    report = legacy if supported else primary
    report["details"]["transportAttempts"] = attempts
    return report


def observe_endpoint(url, transport="streamable-http", credential=None):
    if transport not in {"streamable-http", "sse"}:
        raise ValueError("Use streamable-http or sse for a remote endpoint")
    source = {"kind": "url", "url": _endpoint(url), "transport": transport}
    if urlsplit(url).query:
        source["queryOmitted"] = True
    coverage = {
        "initialize": "not_run",
        **{method: "not_run" for _, method, _, _ in LISTS},
    }
    details = {
        "observedAt": datetime.now(UTC).isoformat(),
        "authorizationHeader": bool(credential),
        "identityScope": credential.identity if credential else "anonymous",
        "protocolVersion": None,
        "objects": {},
        "pages": {},
        "errors": {},
    }
    report = {
        "source": source,
        "coverage": coverage,
        "findings": [],
        "details": details,
    }
    client = (LegacySSEClient if transport == "sse" else DiscoveryClient)(
        url, credential
    )
    versions = ("2024-11-05", *VERSIONS) if transport == "sse" else VERSIONS

    tool_titles = {}

    def record_error(stage, exc):
        err = {"reason": exc.reason}
        if exc.http_status is not None:
            err["httpStatus"] = exc.http_status
        if exc.retry_after is not None:
            err["retryAfter"] = exc.retry_after
        details["errors"][stage] = err
        coverage[stage] = "partial" if details["pages"].get(stage) else "failed"

    try:
        result = client.call(
            "initialize",
            {
                "protocolVersion": versions[0],
                "capabilities": {},
                "clientInfo": {"name": "mcp-radar", "version": __version__},
            },
        )
        version = result.get("protocolVersion")
        if version not in versions:
            raise ObservationError("unsupported_protocol_version")
        client.version = details["protocolVersion"] = version
        caps = result.get("capabilities")
        if not isinstance(caps, dict):
            raise ObservationError("invalid_server_capabilities")
        client.call("notifications/initialized", notification=True)
        coverage["initialize"] = "complete"
        _inspect_fields(
            {"instructions": result.get("instructions")},
            "initialize#",
            report["findings"],
        )
        for capability, method, field, identity in LISTS:
            if capability not in caps:
                coverage[method] = "not_applicable"
                details.setdefault("notApplicableReasons", {})[method] = (
                    f"initialize did not advertise {capability}"
                )
                continue
            try:
                _list_objects(
                    client,
                    method,
                    field,
                    identity,
                    report,
                    index_schema=True,
                    tool_titles=tool_titles if field == "tools" else None,
                )
                coverage[method] = "complete"
            except ObservationError as exc:
                record_error(method, exc)
                if exc.reason == "session_expired":
                    details["requiresFreshSession"] = True
                    break
    except ObservationError as exc:
        record_error("initialize", exc)
    finally:
        # Avoid a second request after the server discarded this session.
        # Keep the ID for redaction of fields collected on earlier pages.
        if not details.get("requiresFreshSession") or isinstance(
            client, LegacySSEClient
        ):
            client.close()
    coverage.setdefault("schema_fields", coverage["tools/list"])
    known_names = {o["name"] for o in details["objects"].get("tools", [])}
    resolved_findings = []
    for finding in report["findings"]:
        if "target" in finding:
            quoted = finding.pop("_targetQuoted", False)
            candidate = finding["target"]
            if candidate in known_names:
                target = candidate
            elif quoted and len(tool_titles.get(candidate.casefold(), ())) == 1:
                target = next(iter(tool_titles[candidate.casefold()]))
            elif (
                _TOOL_ID.fullmatch(candidate)
                and candidate.lower() not in _GENERIC_TARGETS
            ):
                target = candidate
            else:
                continue
            finding["target"] = target
            finding["targetInObservedInventory"] = (
                True
                if target in known_names
                else False
                if coverage["tools/list"] in ("complete", "not_applicable")
                else None
            )
            if finding.pop("targetFromLiteral", False) and target not in known_names:
                finding.pop("target")
        resolved_findings.append(finding)
    report["findings"] = resolved_findings
    # MCP metadata is supplied by the peer, which may reflect token values back
    # in names, resource identifiers or property keys. Filter only at the boundary.
    hidden = [v for _, v in parse_qsl(urlsplit(url).query) if v]
    if client.session:
        hidden.append(client.session)
    if credential:
        hidden.extend(
            t for t in (credential.access_token, credential.refresh_token) if t
        )
    if hidden:
        # A sensitive property name also appears in its RFC 6901 escaped form.
        hidden = sorted(
            {
                form
                for value in hidden
                for form in (value, value.replace("~", "~0").replace("/", "~1"))
            },
            key=len,
            reverse=True,
        )

        def redact(value):
            if isinstance(value, str):
                for secret in hidden:
                    value = value.replace(secret, "[redacted]")
                return value
            if isinstance(value, dict):
                return {redact(k): redact(v) for k, v in value.items()}
            if isinstance(value, list):
                return [redact(v) for v in value]
            return value

        # Keep the report's control fields stable; only external objects, pointers
        # and display identifiers can contain reflected values.
        for objects in details["objects"].values():
            for obj in objects:
                for key in (
                    "name",
                    "uri",
                    "uriTemplate",
                    "properties",
                    "required",
                    "hints",
                    "evidence",
                ):
                    if key in obj:
                        obj[key] = redact(obj[key])
                if index := obj.get("schemaFieldIndex"):
                    original = index["fields"]
                    safe = {}
                    ambiguous = set()
                    for path, fingerprint in original.items():
                        pointer = redact(path)
                        if pointer != path:
                            # A masked field label may collide or change meaning
                            # after normalization. Keep only the global drift.
                            index["status"] = coverage["schema_fields"] = "partial"
                            ambiguous.add(pointer)
                        else:
                            safe[pointer] = fingerprint
                    index["fields"] = {
                        p: v for p, v in safe.items() if p not in ambiguous
                    }
        report["findings"] = [
            {
                k: redact(v) if k not in ("title", "layer", "severity") else v
                for k, v in f.items()
            }
            for f in report["findings"]
        ]
        source["url"] = redact(source["url"])
    return report
