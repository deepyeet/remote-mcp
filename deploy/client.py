#!/usr/bin/env python3
"""CLI for a remote-mcp instance (one client for every instance, R2).

Installed by deploy/install_client.py into a connector directory:
bin/client.py plus connector.json in the parent directory:
{"provider": "custom.<name>", "endpoint":
"https://<node>.tail1d4696.ts.net/mcp", "tools": [...]}.
The tools list is the allowlist for that instance. Missing or
invalid connector.json is an error, never a default."""

import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import sys
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request


ACK_SUPPORTED = True  # server deployed 2026-12-18
# Every tool remote-mcp can serve; an instance's connector.json
# tools list (the allowlist) must be a subset. The 36 host tools are
# the pre-document-pack surface: an existing 36-tool connector.json
# keeps working untouched against a document-pack server (U1.4,
# M-17); the 21 document/job tools are the U1.1 pack registry in
# deterministic tier order.
HOST_TOOLS: set[str] = {
    "exec_command",
    "write_stdin",
    "list_processes",
    "terminate_process",
    "read",
    "search",
    "write_file",
    "move_path",
    "apply_patch",
    "view_image",
    "device_info",
    "host_overview",
    "unit_status",
    "unit_logs",
    "docker_ps",
    "docker_logs",
    "docker_stats",
    "edit_block",
    "read_multiple_files",
    "tail_file",
    "git_status",
    "git_diff",
    "gpu_status",
    "http_probe",
    "unit_control",
    "docker_inspect",
    "docker_control",
    "git_log",
    "git_show",
    "git_blame",
    "file_info",
    "directory_tree",
    "copy_path",
    "create_directory",
    "journal_search",
    "wait_for",
}
DOCUMENT_TOOLS: tuple[str, ...] = (
    "document_capabilities", "document_inspect", "document_find",
    "document_search", "document_extract", "document_render",
    "document_compare", "form_inspect", "scan_process",
    "image_process", "image_stitch", "document_ocr",
    "document_transform", "form_fill", "document_redact",
    "document_sanitize", "document_pipeline", "corpus_ingest",
    "artifact_manage", "job_status", "job_cancel",
)
ALL_TOOLS: set[str] = HOST_TOOLS | set(DOCUMENT_TOOLS)
# Document tools whose minimum access is full (internal/pack
# AccessFull): uploading bytes into the docstore is a write into
# the caller's corpus, so it is gated on holding at least one of
# these in connector.json; download is a read and needs any
# document tool (U1.4 review M3).
FULL_DOCUMENT_TOOLS: frozenset[str] = frozenset({
    "scan_process", "image_process", "image_stitch",
    "document_ocr", "document_transform", "form_fill",
    "document_redact", "document_sanitize", "document_pipeline",
    "corpus_ingest", "artifact_manage", "job_cancel",
})
# Frozen 29-value error_code enum (internal/protocol ErrorCodes,
# schemas/v1/error.schema.json#/$defs/ErrorCode).
ERROR_CODES: frozenset[str] = frozenset({
    "encrypted_pdf", "password_required", "password_wrong",
    "xfa_form", "signed_form_protected", "unsupported_format",
    "missing_dependency", "model_missing", "low_confidence_review",
    "no_document", "output_exists", "path_outside_roots",
    "queue_full", "worker_unavailable", "worker_crashed",
    "worker_restarted", "resource_limit", "budget_exceeded",
    "timeout", "cancelled", "validation_failed",
    "redaction_residue", "form_field_unknown", "form_value_invalid",
    "unmapped_glyphs", "signature_invalid", "duplicate_of",
    "cursor_stale", "needs_input",
})
ALLOWED_TOOLS = ALL_TOOLS  # replaced by config tools in main()
PROTOCOLS = {"2025-11-25", "2025-06-18", "2025-03-26"}
TAILNET_SUFFIX = ".tail1d4696.ts.net"


class McpError(RuntimeError):
    """A transport or protocol failure with no automatic replay."""


class TransferError(McpError):
    """A /docstore/v1 transfer failure.

    ``error_code``/``status`` carry the server's structured error
    (``{"ok": false, "error_code": ..., "error": ...}``) when the
    server answered; both are None when the outcome is unknown
    (network failure after send -- never replayed automatically).
    """

    def __init__(self, message, *, error_code=None, status=None,
                 committed_possible=False):
        super().__init__(message)
        self.error_code = error_code
        self.status = status
        # True when the server may already have promoted the
        # artifact (commit outcome unknown, or a 2xx commit reply
        # that failed validation): the caller is told the
        # candidate artifact_id so it can check instead of
        # assuming nothing landed.
        self.committed_possible = committed_possible


# /docstore/v1 transfer (U1.3 server contract, U1.4 client).
# Uploads always use the resumable /uploads session flow, even
# for zero/small files (U1.4 review B2): a direct POST streaming
# the file body lets a server early-reject (quota/auth/validation
# decided from headers) close the connection while the client is
# still writing, and the broken pipe masks the structured
# error_code in the response. Session create is a small JSON
# body, so an early reject there is always readable. The PATCH
# chunks are not small, so every transfer body also goes out
# under Expect: 100-continue (round 2): headers first, body only
# after a 100, and a final response received instead is surfaced
# with its error_code intact -- the body is never written into a
# closing socket. See _ExpectContinueMixin.
UPLOAD_CHUNK_BYTES = 8 * 1024 * 1024
TRANSFER_TIMEOUT = 300  # socket inactivity; server cap is 5 min/op
# How long to wait for 100/final before sending the body anyway
# (RFC 9110 section 10.1.1 allows sending after a wait). A peer
# or proxy that never answers Expect is remembered per opener,
# so only the first body pays this.
_EXPECT_CONTINUE_WAIT = 10.0
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_UPLOAD_ID = re.compile(r"^up_[0-9a-f]{32}$")
_ANSI_ESCAPE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\\\)|[@-Z\\-_])")
_ERROR_CODE_TOKEN = re.compile(r"^[a-z0-9_-]{1,64}$")


def _sanitize_text(value, cap):
    """Server-supplied prose safe to print: ANSI escapes,
    control characters (newlines and C1 included), and format
    characters -- bidi controls, zero-width marks, BOM, soft
    hyphen (Unicode category Cf, plus Zl/Zp separators) --
    removed, whitespace collapsed, length capped. Non-strings
    become "". Bidi/zero-width stripping matters because ack
    fields/needs_input prose is printed for a human/agent to act
    on: an embedded U+202E or U+200B can visually reorder or
    hide text without changing the bytes a checker sees."""
    if not isinstance(value, str):
        return ""
    text = _ANSI_ESCAPE.sub("", value)
    # Format chars (Cf) are invisible: remove them outright so
    # the visible text is restored. Controls/separators become
    # spaces so words they separated stay separated.
    text = "".join(
        "" if unicodedata.category(c) == "Cf"
        else " " if unicodedata.category(c) in ("Cc", "Zl", "Zp")
        else c for c in text)
    return " ".join(text.split())[:cap]


def _sanitize_error_code(value):
    """A server error_code only if it is a plain token; anything
    else (ANSI, newlines, prose) is dropped, never echoed."""
    if isinstance(value, str) and _ERROR_CODE_TOKEN.match(value):
        return value
    return None


def require_transfer_tools(tools, command):
    """Gate upload/download on the connector.json allowlist (M3).

    Upload writes into the docstore: it needs at least one
    full-access document tool. Download reads: any document
    tool suffices. A host-only (36-tool) config gets neither,
    so an old connector cannot silently gain transfer access
    when the client binary is updated under it.
    """
    tools = set(tools or ())
    if command == "upload":
        if not tools & FULL_DOCUMENT_TOOLS:
            raise McpError(
                "upload requires a full-access document tool in "
                "connector.json tools (e.g. document_ocr, "
                "artifact_manage); this connector has none")
    elif command == "download":
        if not tools & set(DOCUMENT_TOOLS):
            raise McpError(
                "download requires a document tool in "
                "connector.json tools; this connector has none")
    else:
        raise McpError(f"unknown transfer command {command!r}")


def _add_surrogate(request, provider, host):
    # Imported lazily: only present on the Muse VM, so offline
    # tests run anywhere (R2).
    sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
    from dynamic_credentials import add_surrogate_to_request
    add_surrogate_to_request(request, provider, allowed_hosts=[host])


def connector_config_path():
    env = os.environ.get("REMOTE_MCP_CONNECTOR_JSON")
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    # Installed layout: <connector>/bin/client.py, config beside bin/.
    return here.parent.parent / "connector.json"


def load_connector_config(path=None):
    path = Path(path) if path else connector_config_path()
    try:
        doc = json.loads(path.read_text())
    except FileNotFoundError:
        raise McpError(f"connector.json missing at {path}; "
                       "run deploy/install_client.py") from None
    except ValueError:
        raise McpError(f"connector.json at {path} is not JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"provider",
                                                 "endpoint", "tools"}:
        raise McpError("connector.json must have exactly provider, "
                       "endpoint, tools")
    provider, endpoint, tools = doc["provider"], doc["endpoint"], doc["tools"]
    if not isinstance(provider, str) or not provider.startswith("custom."):
        raise McpError("connector.json provider must be custom.<name>")
    parsed = urllib.parse.urlsplit(endpoint if isinstance(endpoint, str)
                                   else "")
    if (parsed.scheme != "https" or not parsed.hostname
            or not parsed.hostname.endswith(TAILNET_SUFFIX)
            or parsed.path != "/mcp" or parsed.username
            or parsed.password or parsed.query or parsed.fragment
            or parsed.port not in (None, 443)):
        raise McpError("connector.json endpoint must be "
                       "https://<node>" + TAILNET_SUFFIX + "/mcp")
    if (not isinstance(tools, list) or not tools
            or not all(isinstance(x, str) for x in tools)
            or not set(tools) <= ALL_TOOLS
            or len(set(tools)) != len(tools)):
        raise McpError("connector.json tools must be a nonempty "
                       "duplicate-free subset of ALL_TOOLS")
    return {"provider": provider, "endpoint": endpoint,
            "tools": set(tools), "host": parsed.hostname}


def daemon_sock_path(config):
    short = config["provider"].removeprefix("custom.").replace("_", "-")
    return Path.home() / "workspace" / f".{short}-mcp.sock"



class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise McpError("MCP endpoint redirected; verify the endpoint before continuing")


class _InterimAwareResponse(http.client.HTTPResponse):
    """HTTPResponse whose begin() can surface a 100 Continue.

    Stdlib begin() reads through a 100 to the final response,
    which is exactly what must not happen before the request
    body is sent: with _expect_interim set, begin() stops at
    the 100 (or at whatever final response arrived instead).
    Without it this is stdlib behavior, so normal
    getresponse() and CONNECT tunnel parsing are unchanged --
    including skipping a 100 that arrives after the body was
    sent anyway on wait expiry.
    """

    _expect_interim = False

    def begin(self):
        if self.headers is not None:
            return
        while True:
            version, status, reason = self._read_status()
            if status != http.client.CONTINUE \
                    or self._expect_interim:
                break
            http.client.parse_headers(self.fp)  # discard 100 hdrs
        self.code = self.status = status
        self.reason = reason.strip()
        if version in ("HTTP/1.0", "HTTP/0.9"):
            self.version = 10
        elif version.startswith("HTTP/1."):
            self.version = 11
        else:
            raise http.client.UnknownProtocol(version)
        self.headers = self.msg = http.client.parse_headers(self.fp)
        tr_enc = self.headers.get("transfer-encoding")
        self.chunked = bool(tr_enc
                            and tr_enc.lower() == "chunked")
        if self.chunked:
            self.chunk_left = None
        self.will_close = self._check_close()
        lengths_csv = ",".join(
            self.headers.get_all("content-length", ()))
        lengths = [v.strip(" \t")
                   for v in lengths_csv.split(",")]
        length = lengths.pop() if lengths else ""
        if self.chunked:
            self.length = None
        elif not all(v == length for v in lengths):
            raise http.client.HTTPException(
                "got conflicting Content-Length values")
        elif re.fullmatch(r"[0-9]+", length):
            self.length = int(length)
        else:
            self.length = None
        if (status in (http.client.NO_CONTENT,
                       http.client.NOT_MODIFIED)
                or 100 <= status < 200
                or self._method == "HEAD"):
            self.length = 0
        if (not self.will_close and not self.chunked
                and self.length is None):
            self.will_close = True


class _ExpectContinueMixin:
    """Expect: 100-continue sequencing for one connection (B2).

    http.client sends headers and body back to back and ignores
    Expect, so a server that early-rejects a >=1MiB PATCH chunk
    without reading the body closes the socket while the client
    is still writing; the broken pipe then masks the structured
    error_code in the final response. This mixin keeps the
    whole urllib path -- ProxyHandler CONNECT tunnel, TLS
    context, surrogate header -- and changes only the send
    sequencing: after a header block carrying
    Expect: 100-continue, the body send first waits for the
    server's answer. A 100 releases the body; a final response
    is stored for getresponse() and the body is suppressed
    (never written into a closing socket), so urllib raises
    HTTPError with the error body readable as usual. No answer
    within _EXPECT_CONTINUE_WAIT sends the body anyway (RFC
    9110 section 10.1.1) and remembers, per opener, that this
    peer/proxy does not answer Expect, so later chunks do not
    each pay the wait. Go's net/http sends the 100 when the
    handler first reads the body and sends the final response
    instead when the handler rejects first, which is the
    contract this relies on.
    """

    response_class = _InterimAwareResponse
    _EXPECT_HEADER = re.compile(
        br"(?im)^expect:[ \t]*100-continue[ \t]*\r?$")

    def __init__(self, *args, _expect_state=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._expect_state = (_expect_state
                              if _expect_state is not None
                              else {"honored": None})
        self._expect_headers_seen = False
        self._expect_pending = False
        self._expect_suppressed = False
        self._expect_final = None

    def send(self, data):
        if self._expect_suppressed:
            # Final response already received: the body (and any
            # chunk terminator) must not be sent at all.
            return
        if self._expect_pending:
            self._expect_pending = False
            if not self._await_continue():
                self._expect_suppressed = True
                return
        elif not self._expect_headers_seen:
            raw = (bytes(data) if isinstance(
                data, (bytes, bytearray, memoryview)) else b"")
            # The header block is one send ending CRLFCRLF; the
            # CONNECT tunnel block is not it.
            if (raw and not raw.startswith(b"CONNECT ")
                    and raw.endswith(b"\r\n\r\n")):
                self._expect_headers_seen = True
                if (self._EXPECT_HEADER.search(raw)
                        and self._expect_state.get("honored")
                        is not False):
                    super().send(data)
                    self._expect_pending = True
                    return
        super().send(data)

    def _await_continue(self):
        """True to send the body (100 received, or the wait
        expired with no answer); False when a final response
        was stored for getresponse() instead."""
        import time

        deadline = time.monotonic() + _EXPECT_CONTINUE_WAIT
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._expect_state["honored"] = False
                return True
            sock = self.sock
            # Decrypted bytes may already sit in the TLS layer
            # where select() on the fd cannot see them.
            pending = (sock.pending()
                       if hasattr(sock, "pending") else 0)
            if not pending:
                readable, _, _ = select.select(
                    [sock], [], [], remaining)
                if not readable:
                    self._expect_state["honored"] = False
                    return True
            response = self._read_interim_response()
            if response.status == http.client.CONTINUE:
                self._expect_state["honored"] = True
                response.close()
                return True
            if 100 < response.status < 200 \
                    and response.status != 101:
                response.close()  # e.g. 103: keep waiting
                continue
            self._expect_state["honored"] = True
            self._expect_final = response
            return False

    def _read_interim_response(self):
        sock = self.sock
        response = self.response_class(sock, method=self._method)
        response._expect_interim = True
        # Unbuffered fp consumes exactly the status line and
        # headers, never prefetches bytes of a following final
        # response into a buffer that would be discarded.
        try:
            response.fp.close()
        except Exception:
            pass
        response.fp = sock.makefile("rb", buffering=0)
        original_timeout = sock.gettimeout()
        try:
            # The peer has started answering; bound header
            # completion well under the transfer timeout. The
            # body read afterwards gets the original timeout.
            sock.settimeout(30)
            response.begin()
        except BaseException:
            response.close()
            raise
        finally:
            try:
                sock.settimeout(original_timeout)
            except OSError:
                pass
        return response

    def getresponse(self):
        if self._expect_final is not None:
            response, self._expect_final = \
                self._expect_final, None
            return response
        return super().getresponse()


class _ExpectHTTPConnection(_ExpectContinueMixin,
                            http.client.HTTPConnection):
    pass


class _ExpectHTTPSConnection(_ExpectContinueMixin,
                             http.client.HTTPSConnection):
    pass


class _ExpectHTTPHandler(urllib.request.HTTPHandler):
    """HTTPHandler using the Expect-aware connection; the
    honored-state is shared across this opener's requests."""

    def __init__(self, debuglevel=0):
        super().__init__(debuglevel)
        self._expect_state = {"honored": None}

    def http_open(self, req):
        state = self._expect_state
        return self.do_open(
            lambda host, timeout=None, **kw:
            _ExpectHTTPConnection(host, timeout=timeout,
                                  _expect_state=state, **kw),
            req)


class _ExpectHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler using the Expect-aware connection. TLS
    context handling is the stdlib default (system/egress CA
    bundle via SSL_CERT_FILE), exactly as before."""

    def __init__(self, debuglevel=0, context=None):
        super().__init__(debuglevel, context=context)
        self._expect_state = {"honored": None}

    def https_open(self, req):
        state = self._expect_state
        return self.do_open(
            lambda host, timeout=None, **kw:
            _ExpectHTTPSConnection(host, timeout=timeout,
                                   _expect_state=state, **kw),
            req, context=self._context)


def build_client_opener(proxy):
    """The one opener construction (production and tests).

    ``proxy`` is the ProxyHandler dict: production passes the
    surrogate/tsnet proxy for https, loopback tests pass {}
    (no proxy). NoRedirect and the Expect-aware HTTP/HTTPS
    handlers replace the build_opener defaults of those types;
    everything else (CONNECT tunnel, TLS, error processing)
    is stdlib urllib, unchanged.
    """
    return urllib.request.build_opener(
        NoRedirect(),
        urllib.request.ProxyHandler(proxy),
        _ExpectHTTPHandler(),
        _ExpectHTTPSHandler())


class Client:
    def __init__(self, config=None, *, opener=None, base_url=None,
                 add_surrogate=None):
        # opener/base_url/add_surrogate are test seams (loopback
        # contract tests); production always goes through the
        # tsnet proxy + surrogate credential. There is deliberately
        # no CLI/env override for them. A test opener must come
        # from build_client_opener({}) so transfer bodies get the
        # same Expect: 100-continue sequencing as production.
        self.config = config or load_connector_config()
        self.endpoint = self.config["endpoint"]
        self.provider = self.config["provider"]
        self.host = self.config["host"]
        if base_url is None:
            parsed = urllib.parse.urlsplit(self.endpoint)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
        self.base_url = base_url.rstrip("/")
        self._add_surrogate = add_surrogate or _add_surrogate
        if opener is None:
            proxy_env = os.environ.get("HTTPS_PROXY")
            if not proxy_env:
                raise McpError(
                    "HTTPS_PROXY is not set; the surrogate proxy is "
                    "required to reach the tailnet endpoint")
            proxy = proxy_env.rsplit(":", 1)[0] + ":3130"
            opener = build_client_opener({"https": proxy})
        self.opener = opener
        self.session = None
        self.protocol = "2025-11-25"
        self.sequence = 0

    def send(self, method, params, *, notification=False):
        self.sequence += 1
        request_id = None if notification else self.sequence
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            body["id"] = request_id
        encoded = json.dumps(body).encode()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol,
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        request = urllib.request.Request(self.endpoint, data=encoded, headers=headers, method="POST")
        self._add_surrogate(request, self.provider, self.host)
        try:
            with self.opener.open(request, timeout=45) as response:
                if session := response.headers.get("Mcp-Session-Id"):
                    if not all(33 <= ord(c) <= 126 for c in session):
                        raise McpError("MCP server returned an invalid session header")
                    self.session = session
                if notification and response.status == 202:
                    return None
                if notification:
                    raise McpError("MCP server did not accept the initialization notification")
                return self.read_result(response, request_id)
        except urllib.error.HTTPError as error:
            raise McpError(f"MCP returned HTTP {error.code}; the operation was not replayed") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise McpError("MCP request did not complete; check any write before retrying") from None

    @staticmethod
    def decode(payload, request_id):
        message = json.loads(payload)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise McpError("MCP returned an invalid JSON-RPC message")
        if type(message.get("id")) is not int or message["id"] != request_id:
            return None
        if "error" in message:
            raise McpError("MCP returned a JSON-RPC error; the operation was not replayed")
        if not isinstance(message.get("result"), dict):
            raise McpError("MCP returned no result object")
        return message["result"]

    @classmethod
    def read_result(cls, response, request_id):
        content_type = response.headers.get_content_type()
        if content_type == "application/json":
            result = cls.decode(response.read(), request_id)
            if result is None:
                raise McpError("MCP returned the wrong request ID")
            return result
        if content_type != "text/event-stream":
            raise McpError("MCP returned an unsupported content type")
        data = []
        while True:
            line = response.readline()
            if not line:
                raise McpError("MCP event stream ended before the matching result")
            line = line.rstrip(b"\r\n")
            if line.startswith(b"data:"):
                data.append(line[5:].lstrip(b" "))
            elif not line and data:
                result = cls.decode(b"\n".join(data), request_id)
                data.clear()
                if result is not None:
                    return result

    def transfer_open(self, method, path, data=None, headers=None,
                      timeout=TRANSFER_TIMEOUT):
        """Open one /docstore/v1 request; caller closes the response.

        Same auth boundary as /mcp (proxy + surrogate, no MCP
        session). HTTP errors become TransferError carrying the
        server's structured error_code; a network failure after
        send is outcome-unknown and is never replayed (M5).
        Every non-empty body carries Expect: 100-continue so an
        early reject (decided from headers, body unread) returns
        its final response instead of a broken pipe (B2); the
        sequencing lives in _ExpectContinueMixin.
        """
        headers = dict(headers or {})
        if (isinstance(data, (bytes, bytearray, memoryview))
                and len(data) > 0
                and not any(key.lower() == "expect"
                            for key in headers)):
            headers["Expect"] = "100-continue"
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers=headers)
        self._add_surrogate(request, self.provider, self.host)
        try:
            return self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            raise _transfer_http_error(error) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise TransferError(
                "transfer request did not complete; outcome "
                "unknown, not replayed") from None

    def transfer_json(self, method, path, data=None, headers=None,
                      timeout=TRANSFER_TIMEOUT):
        """transfer_open + bounded JSON object body ({} on 204)."""
        with self.transfer_open(method, path, data, headers,
                                timeout) as response:
            if response.status == 204:
                return response.status, {}
            try:
                raw = response.read(64 * 1024 + 1)
            except (TimeoutError, OSError):
                raise TransferError(
                    "transfer response did not complete; outcome "
                    "unknown, not replayed") from None
            if len(raw) > 64 * 1024:
                raise TransferError(
                    "transfer response body too large",
                    status=response.status)
            try:
                payload = json.loads(raw)
            except ValueError:
                raise TransferError(
                    "transfer response was not JSON",
                    status=response.status) from None
            if not isinstance(payload, dict):
                raise TransferError(
                    "transfer response was not a JSON object",
                    status=response.status)
            return response.status, payload

    def close(self):
        if not self.session:
            return
        request = urllib.request.Request(self.endpoint, method="DELETE", headers={
            "MCP-Protocol-Version": self.protocol,
            "Mcp-Session-Id": self.session,
        })
        self._add_surrogate(request, self.provider, self.host)
        try:
            with self.opener.open(request, timeout=15):
                pass
        except Exception:
            pass
        self.session = None

    def initialize(self):
        result = self.send("initialize", {
            "protocolVersion": self.protocol,
            "capabilities": {},
            "clientInfo": {"name": "muse-custom-connector", "version": "1"},
        })
        protocol = result.get("protocolVersion")
        capabilities = result.get("capabilities")
        if (
            not isinstance(protocol, str)
            or protocol not in PROTOCOLS
            or not isinstance(capabilities, dict)
            or not isinstance(capabilities.get("tools"), dict)
        ):
            raise McpError("MCP server did not negotiate a supported tool protocol")
        self.protocol = protocol
        self.send("notifications/initialized", {}, notification=True)



def _transfer_http_error(error):
    """Structured TransferError from an HTTPError response body."""
    code = None
    message = ""
    try:
        payload = json.loads(error.read(64 * 1024 + 1))
    except Exception:
        payload = None
    if isinstance(payload, dict):
        code = _sanitize_error_code(payload.get("error_code"))
        message = _sanitize_text(payload.get("error"), 512)
    detail = f"HTTP {error.code}"
    if code:
        detail += f" {code}"
    if message:
        detail += f": {message}"
    return TransferError(f"transfer failed ({detail})",
                         error_code=code, status=error.code)


def parse_artifact_id(value):
    """Normalize sha256:<64hex> (or bare hex) to the hex digest."""
    text = value.strip().lower() if isinstance(value, str) else ""
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    if not _SHA256_HEX.match(text):
        raise McpError(
            "artifact_id must be sha256:<64 hex> (or bare 64 hex)")
    return text


def _label_header(label, fallback):
    """Header-safe X-Filename label, or None to omit it.

    Basename only, no controls/slashes, <=256 chars (the server
    sanitizes again; the label is never a filesystem path).
    Non-ASCII is sent as UTF-8 bytes via a latin-1 carrier string,
    which is how http.client encodes header values.
    """
    raw = label if label else fallback
    raw = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()
    raw = "".join(c for c in raw if ord(c) >= 0x20 and ord(c) != 0x7f)
    raw = raw.strip()[:256]
    if raw in ("", ".", ".."):
        return None
    return raw.encode("utf-8").decode("latin-1")


def _validate_upload_result(payload, sha256_hex, size, status):
    # Every failure here is after a commit reply, so the artifact
    # may already be promoted: committed_possible makes the
    # caller name the candidate artifact_id (review minor).
    if payload.get("ok") is not True:
        raise TransferError("upload response did not report ok",
                            status=status, committed_possible=True)
    artifact_id = payload.get("artifact_id")
    if artifact_id != f"sha256:{sha256_hex}":
        raise TransferError(
            "upload response artifact_id does not match the "
            f"local sha256:{sha256_hex}", status=status,
            committed_possible=True)
    # Strict int: True == 1 must not pass as a byte count.
    if type(payload.get("bytes")) is not int \
            or payload["bytes"] != size:
        raise TransferError(
            "upload response byte count does not match the "
            "local file", status=status, committed_possible=True)
    media_type = _sanitize_text(payload.get("media_type"), 128)
    return {
        "ok": True,
        "artifact_id": artifact_id,
        "sha256": sha256_hex,
        "bytes": size,
        "media_type": media_type or "application/octet-stream",
        "deduped": payload.get("deduped") is True,
    }


def upload_file(client, local_path, label=None, retention=None, *,
                chunk_bytes=UPLOAD_CHUNK_BYTES):
    """Upload one regular file; return the verified artifact dict.

    The local SHA-256 is computed first and sent as
    expected_sha256 / X-Expected-SHA256, so the server only
    promotes bytes that hash to the artifact_id printed here.
    Symlinks and non-regular files are refused. Every size,
    zero-byte included, uses the resumable /docstore/v1/uploads
    session flow (create -> PATCH chunks -> commit): a direct
    streaming POST loses the structured error_code when the
    server early-rejects without reading the body (B2).
    """
    config = getattr(client, "config", None)
    if isinstance(config, dict) and "tools" in config:
        require_transfer_tools(config["tools"], "upload")
    if retention not in (None, "origin", "ephemeral_sensitive"):
        raise McpError(
            "retention must be origin or ephemeral_sensitive")
    if type(chunk_bytes) is not int or chunk_bytes <= 0:
        raise McpError("invalid upload chunk size")
    path = Path(local_path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise McpError(f"upload source does not exist: {path}") from None
    if stat.S_ISLNK(st.st_mode):
        raise McpError(f"refusing to upload a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise McpError(f"upload source is not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        fst = os.fstat(source.fileno())
        if not stat.S_ISREG(fst.st_mode):
            raise McpError(
                f"upload source is not a regular file: {path}")
        size = fst.st_size
        hasher = hashlib.sha256()
        counted = 0
        while chunk := source.read(1024 * 1024):
            hasher.update(chunk)
            counted += len(chunk)
        if counted != size:
            raise McpError(
                "upload source changed size while hashing; "
                "not uploaded")
        sha256_hex = hasher.hexdigest()
        source.seek(0)
        label_value = _label_header(label, path.name)
        try:
            return _upload_resumable(
                client, source, size, sha256_hex, label_value,
                retention, chunk_bytes)
        except TransferError as error:
            if error.committed_possible:
                # Commit-phase only: the artifact may already be
                # promoted, so name the candidate artifact_id for
                # the caller to check/re-upload (same bytes dedup
                # server-side). A pre-commit failure -- session
                # create or a PATCH chunk, structured early
                # reject or lost reply alike -- cannot have
                # promoted anything, so committed_possible stays
                # False and no candidate is claimed.
                raise TransferError(
                    f"{error}; candidate artifact_id "
                    f"sha256:{sha256_hex}",
                    error_code=error.error_code,
                    status=error.status,
                    committed_possible=True) from None
            raise


def _upload_resumable(client, source, size, sha256_hex, label_value,
                      retention, chunk_bytes):
    meta = {"total_bytes": size, "expected_sha256": sha256_hex}
    if label_value:
        # JSON body carries the label as real UTF-8 text.
        meta["filename"] = label_value.encode(
            "latin-1").decode("utf-8", "replace")
    if retention:
        meta["retention"] = retention
    _status, payload = client.transfer_json(
        "POST", "/docstore/v1/uploads",
        data=json.dumps(meta).encode(),
        headers={"Content-Type": "application/json"})
    upload_id = payload.get("upload_id")
    if (payload.get("ok") is not True
            or not isinstance(upload_id, str)
            or not _UPLOAD_ID.match(upload_id)
            or type(payload.get("offset")) is not int
            or payload["offset"] != 0):
        raise TransferError(
            "upload session create returned an invalid response")
    try:
        offset = 0
        while offset < size:
            source.seek(offset)
            chunk = source.read(min(chunk_bytes, size - offset))
            if not chunk:
                raise McpError(
                    "upload source shrank during upload; "
                    "session discarded")
            end = offset + len(chunk) - 1
            _status, payload = client.transfer_json(
                "PATCH", f"/docstore/v1/uploads/{upload_id}",
                data=chunk,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(len(chunk)),
                    "Content-Range":
                        f"bytes {offset}-{end}/{size}",
                })
            if (payload.get("ok") is not True
                    or type(payload.get("offset")) is not int
                    or payload["offset"] != end + 1):
                raise TransferError(
                    "upload chunk response offset mismatch; "
                    "session discarded")
            offset = end + 1
        try:
            status, payload = client.transfer_json(
                "POST", f"/docstore/v1/uploads/{upload_id}/commit",
                data=b"",
                headers={"Content-Length": "0",
                         "X-Expected-SHA256": sha256_hex})
        except TransferError as error:
            # A malformed 2xx commit reply (not JSON / oversized /
            # not an object) may still mean the artifact was
            # promoted; so may a lost reply. Either way the
            # candidate artifact_id must be named.
            if error.status is None or 200 <= error.status < 300:
                error.committed_possible = True
            raise
        return _validate_upload_result(payload, sha256_hex, size,
                                       status)
    except BaseException:
        # Best-effort session cleanup so an abandoned session does
        # not pin quota until expiry; the original error (whose
        # outcome may be unknown) is what the caller sees. A
        # re-upload of the same bytes dedups server-side.
        try:
            client.transfer_json(
                "DELETE", f"/docstore/v1/uploads/{upload_id}",
                timeout=15)
        except Exception:
            pass
        raise


def download_artifact(client, artifact_id, local_path,
                      overwrite=False):
    """Download one artifact to a local path, SHA-256 verified.

    Streams to a 0600 temp file in the destination directory,
    verifies the digest against the artifact_id (and the
    X-Content-SHA256 header when present), then publishes
    atomically: os.link (no-clobber) by default, os.replace with
    --overwrite. Symlink destinations are refused either way, and
    a failed download never touches an existing destination.
    """
    config = getattr(client, "config", None)
    if isinstance(config, dict) and "tools" in config:
        require_transfer_tools(config["tools"], "download")
    sha256_hex = parse_artifact_id(artifact_id)
    dest = Path(local_path)
    try:
        st = os.lstat(dest)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise McpError(
                f"refusing to download onto a symlink: {dest}")
        if stat.S_ISDIR(st.st_mode):
            raise McpError(
                f"download destination is a directory: {dest}")
        if not stat.S_ISREG(st.st_mode):
            raise McpError(
                "download destination is not a regular file: "
                f"{dest}")
        if not overwrite:
            raise McpError(
                f"download destination exists (use --overwrite): "
                f"{dest}")
    parent = dest.parent if str(dest.parent) else Path(".")
    if not parent.is_dir():
        raise McpError(
            f"download destination directory does not exist: "
            f"{parent}")
    response = client.transfer_open(
        "GET", f"/docstore/v1/artifacts/{sha256_hex}")
    tmp_path = None
    try:
        if response.status != 200:
            raise TransferError(
                f"download returned HTTP {response.status}",
                status=response.status)
        header_sha = response.headers.get("X-Content-SHA256")
        if header_sha and header_sha.strip().lower() \
                .removeprefix("sha256:") != sha256_hex:
            raise TransferError(
                "download X-Content-SHA256 header does not match "
                "the artifact_id")
        media_type = response.headers.get_content_type()
        length = response.headers.get("Content-Length")
        fd, tmp_name = tempfile.mkstemp(
            prefix=".remote-mcp-download-", dir=str(parent))
        tmp_path = Path(tmp_name)
        hasher = hashlib.sha256()
        counted = 0
        with os.fdopen(fd, "wb") as sink:
            os.fchmod(sink.fileno(), 0o600)
            try:
                while chunk := response.read(256 * 1024):
                    hasher.update(chunk)
                    counted += len(chunk)
                    sink.write(chunk)
            except (TimeoutError, OSError) as error:
                raise TransferError(
                    "download stream did not complete; "
                    f"destination untouched ({error})") from None
            sink.flush()
            os.fsync(sink.fileno())
        if length is not None and str(counted) != length.strip():
            raise TransferError(
                "download byte count does not match "
                "Content-Length")
        if hasher.hexdigest() != sha256_hex:
            raise TransferError(
                "downloaded bytes failed sha256 verification; "
                "destination untouched")
        if overwrite:
            # Re-check: never replace through a symlink that
            # appeared while streaming (os.replace would replace
            # the link itself, but the contract refuses symlinks).
            try:
                now = os.lstat(dest)
            except FileNotFoundError:
                now = None
            if now is not None and stat.S_ISLNK(now.st_mode):
                raise McpError(
                    f"refusing to download onto a symlink: {dest}")
            os.replace(tmp_path, dest)
        else:
            try:
                os.link(tmp_path, dest)
            except FileExistsError:
                raise McpError(
                    "download destination exists (use "
                    f"--overwrite): {dest}") from None
            os.unlink(tmp_path)
        tmp_path = None
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass  # durability best-effort once published
        return {
            "ok": True,
            "artifact_id": f"sha256:{sha256_hex}",
            "sha256": sha256_hex,
            "bytes": counted,
            "media_type": media_type,
            "path": str(dest),
        }
    finally:
        response.close()
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# Ack ints are byte counts / scalar fields, never arbitrary
# precision: bound them to int64 so a hostile payload cannot
# smuggle a megabyte of digits through --ack (round-2 minor).
_ACK_INT_MAX = 2 ** 63 - 1
_ACK_FIELD_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_ACK_NESTED_PATH = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_ACK_TRUNCATED_FIELD = re.compile(
    r"^[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?"
    r"(\[[0-9]+\])*(\.[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?"
    r"(\[[0-9]+\])*)*$")
_ACK_SUCCESS_KEYS = frozenset({
    "ok", "bytes", "fields", "nestedKeys", "image_count",
    "resource_link_count", "truncation"})
_ACK_ERROR_KEYS = _ACK_SUCCESS_KEYS | frozenset({
    "error", "error_code", "hint", "next_action",
    "retry_after_ms", "needs_input", "prompt"})
_TRUNCATION_KEYS = frozenset({
    "truncated", "reason", "unit", "original_size",
    "returned_size", "truncated_fields", "artifact_id", "cursor"})


def _is_int(value):
    return type(value) is int  # bool is not an int here


def _valid_truncation(value):
    """TruncationMeta shape (envelope.schema.json), strict ints."""
    if not isinstance(value, dict) \
            or not set(value) <= _TRUNCATION_KEYS \
            or value.get("truncated") is not True \
            or value.get("reason") not in (
                "field_limit", "aggregate_budget", "item_limit",
                "inline_result_budget") \
            or value.get("unit") not in (
                "bytes", "codepoints", "items") \
            or not _is_int(value.get("original_size")) \
            or not 1 <= value["original_size"] <= _ACK_INT_MAX \
            or not _is_int(value.get("returned_size")) \
            or not 0 <= value["returned_size"] \
            < value["original_size"]:
        return False
    fields = value.get("truncated_fields")
    if fields is not None:
        if (not isinstance(fields, list)
                or not 1 <= len(fields) <= 64
                or not all(isinstance(f, str)
                           and 1 <= len(f) <= 128
                           and _ACK_TRUNCATED_FIELD.match(f)
                           for f in fields)
                or len(set(fields)) != len(fields)):
            return False
    if value["reason"] == "field_limit" and fields is None:
        return False
    artifact_id = value.get("artifact_id")
    if artifact_id is not None and not (
            isinstance(artifact_id, str)
            and re.match(r"^sha256:[0-9a-f]{64}$", artifact_id)):
        return False
    if value["reason"] == "inline_result_budget" \
            and artifact_id is None:
        return False
    cursor = value.get("cursor")
    if cursor is not None and not (
            isinstance(cursor, str) and 1 <= len(cursor) <= 512
            and _sanitize_text(cursor, 512) == cursor):
        return False
    return True


def _valid_ack_payload(sc):
    """ConvertAckPayload shape (error.schema.json), checked
    before passthrough so a malformed or hostile structuredContent
    cannot smuggle an unbounded dump through --ack (M1): known
    keys only, fields <=64 scalar values with strings <=201,
    nestedKeys <=64 dotted paths, bytes a strict int, error_code
    in the frozen enum, prompt/needs_input pairing enforced.
    The ok flag itself is cross-checked against isError by the
    caller, so ok is only required to be a bool here."""
    if not isinstance(sc, dict) or type(sc.get("ok")) is not bool \
            or not _is_int(sc.get("bytes")) \
            or not 0 <= sc["bytes"] <= _ACK_INT_MAX:
        return False
    is_error_shape = sc["ok"] is False or "error" in sc \
        or "error_code" in sc
    if not set(sc) <= (_ACK_ERROR_KEYS if is_error_shape
                       else _ACK_SUCCESS_KEYS):
        return False
    fields = sc.get("fields")
    if fields is not None:
        if not isinstance(fields, dict) or len(fields) > 64:
            return False
        for key, value in fields.items():
            if not isinstance(key, str) \
                    or not _ACK_FIELD_KEY.match(key):
                return False
            if isinstance(value, str):
                if len(value) > 201:
                    return False
            elif isinstance(value, bool) or value is None:
                pass
            elif _is_int(value):
                if abs(value) > _ACK_INT_MAX:
                    return False
            elif isinstance(value, float):
                if value != value or value in (
                        float("inf"), float("-inf")):
                    return False
            else:
                return False
    nested = sc.get("nestedKeys")
    if nested is not None:
        if (not isinstance(nested, list) or len(nested) > 64
                or not all(isinstance(k, str)
                           and 1 <= len(k) <= 128
                           and _ACK_NESTED_PATH.match(k)
                           for k in nested)
                or len(set(nested)) != len(nested)):
            return False
    for key, cap in (("image_count", 4),
                     ("resource_link_count", 256)):
        if key in sc and (not _is_int(sc[key])
                          or not 1 <= sc[key] <= cap):
            return False
    if "truncation" in sc and not _valid_truncation(
            sc["truncation"]):
        return False
    if not is_error_shape:
        return True
    # ConvertAckError: error prose is required and bounded.
    if not isinstance(sc.get("error"), str) \
            or not 1 <= len(sc["error"]) <= 1024:
        return False
    if "error_code" in sc and sc["error_code"] not in ERROR_CODES:
        return False
    for key, cap in (("hint", 512), ("next_action", 128),
                     ("prompt", 512)):
        if key in sc and (not isinstance(sc[key], str)
                          or not 1 <= len(sc[key]) <= cap):
            return False
    if "retry_after_ms" in sc and (
            not _is_int(sc["retry_after_ms"])
            or not 0 <= sc["retry_after_ms"] <= 3600000):
        return False
    needs = sc.get("needs_input")
    if needs is not None and (
            not isinstance(needs, list)
            or not 1 <= len(needs) <= 32
            or not all(isinstance(n, str) and 1 <= len(n) <= 128
                       for n in needs)
            or len(set(needs)) != len(needs)):
        return False
    code = sc.get("error_code")
    if code == "needs_input" and (needs is None
                                  or "prompt" not in sc):
        return False
    if code not in ("needs_input", "password_required") and (
            needs is not None or "prompt" in sc):
        return False
    return True


def _sanitize_ack_fields(fields):
    """Ack fields with string values sanitized (bidi/zero-width
    included); keys are already regex-validated by the caller."""
    return {
        key: (_sanitize_text(value, 201)
              if isinstance(value, str) else value)
        for key, value in fields.items()}


def _sanitize_needs_input(needs):
    """needs_input names sanitized, empties dropped, duplicates
    (including duplicates created by sanitizing) removed."""
    out = []
    for name in needs:
        clean = _sanitize_text(name, 128)
        if clean and clean not in out:
            out.append(clean)
    return out[:32]


def slim_ack(result):
    """Compact acknowledgement: scalars only, no nested state dumps.

    Mutation tools often return full state (30KB+); for interactive work
    the caller usually needs ok/error plus a few scalar fields. Full
    result remains available without --ack.
    """
    sc0 = result.get("structuredContent")
    # Server ack passthrough, only after ConvertAckPayload shape
    # validation (M1): an unvalidated passthrough would let any
    # structuredContent dump unbounded nested state through --ack.
    # ok is never taken on trust: isError, an ok that is not
    # exactly True, or a present error/error_code each force
    # ok:false, so an error ack (ok:true plus error prose
    # included) cannot slim to ok:true even without isError.
    # Prompt, bytes and truncation ride along verbatim
    # (validated) on error acks; all server prose -- error,
    # hint, next_action, prompt, fields values, needs_input
    # names -- is sanitized (bidi/zero-width included) before
    # printing.
    if _valid_ack_payload(sc0):
        ack = dict(sc0)
        for key, cap in (("error", 1024), ("hint", 512),
                         ("next_action", 128), ("prompt", 512)):
            if key in ack:
                ack[key] = _sanitize_text(ack[key], cap)
        if isinstance(ack.get("fields"), dict):
            ack["fields"] = _sanitize_ack_fields(ack["fields"])
        if isinstance(ack.get("needs_input"), list):
            ack["needs_input"] = _sanitize_needs_input(
                ack["needs_input"])
        ack["ok"] = bool(sc0["ok"] is True
                         and not result.get("isError")
                         and "error" not in sc0
                         and "error_code" not in sc0)
        return ack
    # StructuredError without server ack projection (older server,
    # or a result that bypassed ConvertAck): project error_code
    # and friends top-level so --ack never hides the code, and
    # keep prompt/bytes/truncation when they are well-formed.
    if isinstance(sc0, dict) and sc0.get("ok") is False \
            and sc0.get("error_code") in ERROR_CODES:
        ack = {"ok": False, "error_code": sc0["error_code"]}
        for key, cap in (("error", 1024), ("hint", 512),
                         ("next_action", 128), ("prompt", 512)):
            if key in sc0:
                ack[key] = _sanitize_text(sc0[key], cap)
        if _is_int(sc0.get("retry_after_ms")) \
                and 0 <= sc0["retry_after_ms"] <= 3600000:
            ack["retry_after_ms"] = sc0["retry_after_ms"]
        needs = sc0.get("needs_input")
        if isinstance(needs, list) and len(needs) <= 32 and all(
                isinstance(n, str) and 1 <= len(n) <= 128
                for n in needs):
            ack["needs_input"] = _sanitize_needs_input(needs)
        if _is_int(sc0.get("bytes")) \
                and 0 <= sc0["bytes"] <= _ACK_INT_MAX:
            ack["bytes"] = sc0["bytes"]
        if _valid_truncation(sc0.get("truncation")):
            ack["truncation"] = sc0["truncation"]
        return ack
    # Generic slim: anything but ok exactly True (ok:false, 0,
    # "false", 1, ...), or a present error/error_code, is an
    # error even when isError is absent. A missing ok keeps the
    # historical default (success unless isError/error).
    sc = sc0 if isinstance(sc0, dict) else {}
    ok = (not result.get("isError")
          and ("ok" not in sc or sc.get("ok") is True)
          and "error" not in sc
          and "error_code" not in sc)
    ack = {"ok": ok, "bytes": len(json.dumps(result))}
    if sc.get("error_code") in ERROR_CODES:
        ack["error_code"] = sc["error_code"]
    if isinstance(sc.get("error"), str):
        error_text = _sanitize_text(sc["error"], 1024)
        if error_text:
            ack["error"] = error_text
    if isinstance(sc0, dict):
        fields = {}
        for key, value in sc.items():
            if len(fields) >= 64:
                break
            if not isinstance(key, str) \
                    or not _ACK_FIELD_KEY.match(key) \
                    or key in ("ok", "error", "error_code"):
                continue
            if isinstance(value, str):
                fields[key] = _sanitize_text(value, 201)
            elif isinstance(value, float):
                if value == value and value not in (
                        float("inf"), float("-inf")):
                    fields[key] = value
            elif isinstance(value, bool) or value is None:
                fields[key] = value
            elif _is_int(value) and abs(value) <= _ACK_INT_MAX:
                fields[key] = value
        ack["fields"] = fields
        ack["nestedKeys"] = [
            k for k, v in sc.items()
            if isinstance(v, (dict, list))
            and isinstance(k, str)
            and _ACK_NESTED_PATH.match(k) and len(k) <= 128][:64]
    texts = [c.get("text", "") for c in result.get("content", [])
             if isinstance(c, dict) and c.get("type") == "text"]
    if texts and texts != ["tool completed"]:
        ack["text"] = _sanitize_text(texts[0], 500)
    return ack


_IMAGE_EXT = {"image/png": ".png", "image/jpeg": ".jpg",
              "image/gif": ".gif", "image/webp": ".webp"}


def present_result(result):
    """Shape a tool result for the agent (R2): image content is
    saved to /tmp (0600, O_EXCL) and replaced by its path -- base64
    in stdout would land ~133k chars of text in context per 100KB
    image. A text item duplicating structuredContent is dropped
    (the server sends both; that doubles context)."""
    if not isinstance(result, dict):
        return result
    content = result.get("content")
    if not isinstance(content, list):
        return result
    structured = result.get("structuredContent")
    # Decode every image before writing any: a malformed later
    # image must not leave earlier /tmp files behind unnamed.
    decoded = {}
    for index, item in enumerate(content):
        if isinstance(item, dict) and item.get("type") == "image" \
                and isinstance(item.get("data"), str):
            decoded[index] = base64.b64decode(item["data"],
                                              validate=True)
    out = []
    written = []
    try:
        for index, item in enumerate(content):
            if not isinstance(item, dict):
                out.append(item); continue
            if index in decoded:
                mime = item.get("mimeType", "image/png")
                data = decoded[index]
                path = Path("/tmp") / (
                    f"remote-mcp-{secrets.token_hex(8)}"
                    f"{_IMAGE_EXT.get(mime, '.img')}")
                fd = os.open(path,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600)
                written.append(path)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                out.append({"type": "image", "path": str(path),
                            "mimeType": mime, "bytes": len(data)})
                continue
            if item.get("type") == "resource_link":
                # Passthrough verbatim (uri/name/mimeType/size):
                # the caller downloads via `download <artifact_id>`
                # when it wants the bytes (U1.4).
                out.append(item)
                continue
            if item.get("type") == "text" and structured is not None:
                try:
                    if json.loads(item.get("text", "")) == structured:
                        continue
                except ValueError:
                    pass
            out.append(item)
    except BaseException:
        for path in written:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    return {**result, "content": out}


def load_calls(path):
    """Read and validate a batch calls file before connecting.

    The file is a JSON list of {"name": ..., "arguments": {...}}.
    Every name must be allowlisted; arguments defaults to {}.
    """
    raw = sys.stdin.buffer.read() if str(path) == "-" else Path(path).read_bytes()
    calls = json.loads(raw)
    if not isinstance(calls, list) or not calls:
        raise ValueError("calls file must be a nonempty JSON list")
    if len(calls) > 64:
        raise ValueError("batch is capped at 64 calls")
    validated = []
    for index, call in enumerate(calls):
        if not isinstance(call, dict) or set(call) - {"name", "arguments"}:
            raise ValueError(f"call {index} must be an object with name and optional arguments")
        name = call.get("name")
        if name not in ALLOWED_TOOLS:
            raise ValueError(f"call {index}: {name!r} is not in ALLOWED_TOOLS")
        arguments = call.get("arguments", {})
        if not isinstance(arguments, dict):
            raise ValueError(f"call {index}: arguments must be a JSON object")
        validated.append({"name": name, "arguments": arguments})
    return validated


def run_batch(client, calls):
    """Run calls sequentially on one session. A failed call becomes an
    error entry and does not abort the rest. Returns (results, any_error)."""
    results = []
    any_error = False
    for call in calls:
        try:
            result = client.send("tools/call", {"name": call["name"], "arguments": call["arguments"]})
            entry = {"name": call["name"], "result": result}
            if result.get("isError"):
                any_error = True
        except Exception as error:  # per-call isolation; keep going
            entry = {"name": call["name"], "error": str(error)}
            any_error = True
        results.append(entry)
    return results, any_error


# --- persistent daemon -------------------------------------------------
# One long-lived process holds the MCP session so interactive calls skip
# initialize/close (~6s on a slow path). CLI talks to it over a Unix
# socket in the workspace; if no daemon answers, calls go direct.
DAEMON_SOCK = None  # set from connector.json in main()
# Bump when the daemon wire/handshake changes. A daemon started
# by an older client.py (stale code and/or a stale tool allowlist
# from a since-edited connector.json) must not silently serve
# calls for the new client (U1.4 review M2): status carries the
# protocol + allowlist, and a mismatch restarts it before any
# tool call is sent, so the retry cannot double-execute.
DAEMON_PROTOCOL = 2


def daemon_request(payload, timeout=120):
    """Send one JSON line to the daemon; return parsed reply or None."""
    import socket

    if not DAEMON_SOCK.exists():
        return None
    encoded = json.dumps(payload).encode() + b"\n"
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(DAEMON_SOCK))
            # Mark sent BEFORE sendall: a sendall that fails
            # part-way may already have delivered the call, so
            # the no-replay guard below must treat it as sent.
            # (Connect failure above is still provably unsent.)
            sent = True
            sock.sendall(encoded)
            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
        return json.loads(b"".join(chunks).split(b"\n")[0])
    except (OSError, ValueError):
        if sent and "name" in payload:
            # M5/R2: tool call may have run; never fall back to a
            # direct call (double execution). Probes (status/stop)
            # fall through to None: daemon busy != daemon down, and
            # ensure_daemon treats a connectable socket as up.
            raise McpError(
                "daemon reply lost after send; outcome unknown, "
                "not replayed") from None
        return None



def _daemon_socket_connectable():
    """True when something accepts on the daemon socket (a busy
    daemon whose status reply timed out), False when the socket
    file is stale (connect refused) or absent."""
    import socket

    if DAEMON_SOCK is None or not DAEMON_SOCK.exists():
        return False
    try:
        with socket.socket(socket.AF_UNIX,
                           socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(str(DAEMON_SOCK))
        return True
    except OSError:
        return False


def ensure_daemon(wait_seconds=30):
    """Start the daemon on demand if none is running; return True if up."""
    import subprocess
    import time

    if daemon_request({"command": "status"}, timeout=3):
        return True
    if _daemon_socket_connectable():
        # Busy daemon: spawning a competitor would unlink its
        # socket and split the session. Queue behind it instead;
        # a stale allowlist still surfaces as a not-executed
        # rejection that daemon_call restarts from.
        return True
    if DAEMON_SOCK is not None and DAEMON_SOCK.exists():
        DAEMON_SOCK.unlink()  # stale socket file, daemon gone
    log = open(Path.home() / "workspace" / ".mcp-daemon.log", "ab")
    subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "serve"],
        stdout=log, stderr=log, start_new_session=True)
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        if daemon_request({"command": "status"}, timeout=3):
            return True
        time.sleep(0.5)
    return False


def _daemon_handshake_ok(status, tools):
    return (isinstance(status, dict) and status.get("ok") is True
            and status.get("daemon_protocol") == DAEMON_PROTOCOL
            and status.get("tools") == sorted(tools))


def _restart_daemon(tools, request, ensure, sleep):
    """Stop the answering daemon and start a fresh one; True
    when a handshake-matching daemon answers afterwards. Only
    ever called before a tool call was sent, or after a reply
    proving the call was not executed, so restarting here can
    never replay a mutation."""
    request({"command": "stop"}, timeout=5)
    for _ in range(100):
        status = request({"command": "status"}, timeout=1)
        if _daemon_handshake_ok(status, tools):
            return True  # someone else already restarted it
        if status is None:
            # Daemon no longer answers. Its socket file may
            # still exist (stale: stop/crash without unlink) --
            # route through ensure() anyway: ensure_daemon
            # unlinks a stale socket before spawning, and
            # refuses to spawn a competitor while the socket is
            # still connectable (busy daemon), in which case
            # the handshake check below simply fails.
            break
        sleep(0.1)
    else:
        return False
    if not ensure():
        return False
    return _daemon_handshake_ok(
        request({"command": "status"}, timeout=3), tools)


def daemon_call(name, arguments, tools, *, request=None,
                ensure=None, sleep=None):
    """One tool call through the daemon, restarting a stale
    daemon exactly once. Returns the daemon reply, or None when
    no usable daemon answers and the caller should go direct
    (the call has not been sent anywhere yet in that case).

    No-replay (M5): a lost reply raises from daemon_request and
    is never retried; the only retry is after a reply that
    proves non-execution (executed:false from a current daemon,
    or the legacy allowlist rejection string from a stale one).
    """
    request = request or daemon_request
    ensure = ensure or ensure_daemon
    if sleep is None:
        import time
        sleep = time.sleep
    status = request({"command": "status"}, timeout=3)
    if status is not None and not _daemon_handshake_ok(status, tools):
        if not _restart_daemon(tools, request, ensure, sleep):
            return None
    elif status is None and not ensure():
        return None
    payload = {"name": name, "arguments": arguments,
               "tools": sorted(tools),
               "daemon_protocol": DAEMON_PROTOCOL}
    reply = request(payload)
    if reply is None:
        return None
    error = reply.get("error") if isinstance(reply, dict) else None
    not_executed = isinstance(reply, dict) and (
        reply.get("executed") is False
        or (isinstance(error, str)
            and error.endswith("is not in ALLOWED_TOOLS")))
    if not not_executed:
        return reply
    # Stale daemon rejected without executing (its allowlist or
    # protocol predates this client/config): restart once and
    # send the call to the fresh daemon. A second rejection is
    # returned as-is; there is no retry loop.
    if not _restart_daemon(tools, request, ensure, sleep):
        return reply
    return request(payload)


def serve_daemon(config, idle_seconds=4 * 3600):
    """Hold one MCP session; serve calls until idle timeout or stop."""
    import socket
    import threading
    import time

    client = Client(config)
    client.initialize()
    if DAEMON_SOCK.exists():
        DAEMON_SOCK.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(DAEMON_SOCK))
    os.chmod(DAEMON_SOCK, 0o600)
    server.listen(8)
    server.settimeout(5)
    lock = threading.Lock()
    last_used = time.time()

    def keepalive():
        # Server sessions expire (~10 min TTL); a periodic ping keeps the
        # session warm so interactive calls never pay re-initialize.
        while True:
            time.sleep(240)
            with lock:
                try:
                    client.send("ping", {})
                except Exception:
                    try:
                        client.session = None
                        client.initialize()
                    except Exception:
                        pass

    threading.Thread(target=keepalive, daemon=True).start()
    print(f"daemon ready pid={os.getpid()} sock={DAEMON_SOCK}", flush=True)
    try:
        while time.time() - last_used < idle_seconds:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            with conn:
                data = b""
                while b"\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                try:
                    payload = json.loads(data.split(b"\n")[0])
                except ValueError:
                    conn.sendall(b'{"error": "bad json"}\n')
                    continue
                last_used = time.time()
                if payload.get("command") == "stop":
                    conn.sendall(b'{"ok": true, "stopping": true}\n')
                    break
                if payload.get("command") == "status":
                    conn.sendall(json.dumps(
                        {"ok": True, "pid": os.getpid(),
                         "session": bool(client.session),
                         "daemon_protocol": DAEMON_PROTOCOL,
                         "tools": sorted(ALLOWED_TOOLS)}
                        ).encode() + b"\n")
                    continue
                name = payload.get("name")
                if payload.get("tools") is not None and (
                        payload["tools"] != sorted(ALLOWED_TOOLS)
                        or payload.get("daemon_protocol")
                        != DAEMON_PROTOCOL):
                    # Client and daemon disagree on the allowlist
                    # or protocol: this daemon is stale. Reject
                    # with executed:false proof so the client can
                    # restart it and retry without replay risk.
                    conn.sendall(json.dumps(
                        {"error": "stale daemon: tool allowlist "
                                  "or protocol mismatch",
                         "error_code": "daemon_stale",
                         "executed": False}).encode() + b"\n")
                    continue
                if name not in ALLOWED_TOOLS:
                    conn.sendall(json.dumps(
                        {"error": f"{name!r} is not in ALLOWED_TOOLS",
                         "error_code": "tool_not_allowed",
                         "executed": False}).encode() + b"\n")
                    continue
                with lock:
                    try:
                        result = client.send("tools/call", {
                            "name": name,
                            "arguments": payload.get("arguments", {})})
                        reply = {"result": result}
                    except Exception as error:
                        if "HTTP 404" not in str(error):
                            # M5: only a session-expired 404 proves
                            # the tool did not run; anything else
                            # must not replay tools/call.
                            reply = {"error": str(error)}
                            conn.sendall(json.dumps(reply).encode()
                                         + b"\n")
                            continue
                        # Session expired (10-min TTL): re-init once.
                        try:
                            client.session = None
                            client.initialize()
                            result = client.send("tools/call", {
                                "name": name,
                                "arguments": payload.get("arguments", {})})
                            reply = {"result": result, "reinitialized": True}
                        except Exception as retry_error:
                            reply = {"error": str(retry_error)}
                try:
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except OSError:
                    pass  # caller gave up; daemon survives (R2)
    finally:
        try:
            client.close()
        finally:
            server.close()
            if DAEMON_SOCK.exists():
                DAEMON_SOCK.unlink()
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    listing = subparsers.add_parser("list-tools")
    listing.add_argument("--cursor")
    calling = subparsers.add_parser("call-tool")
    calling.add_argument("--name", required=True)
    calling.add_argument("--ack", action="store_true", help="print slim acknowledgement instead of full result")
    arg_src = calling.add_mutually_exclusive_group(required=True)
    arg_src.add_argument("--arguments-file", type=Path)
    # stdin JSON keeps large/sensitive arguments (form values,
    # redaction targets) out of shell history and argv (M-19).
    arg_src.add_argument("--arguments-stdin", action="store_true")
    uploading = subparsers.add_parser(
        "upload", help="upload a file via the resumable "
                       "/docstore/v1/uploads session flow")
    uploading.add_argument("local_path")
    uploading.add_argument("--label",
                           help="origin label (default: basename)")
    uploading.add_argument(
        "--retention", choices=("origin", "ephemeral_sensitive"))
    downloading = subparsers.add_parser(
        "download", help="download an artifact, sha256-verified")
    downloading.add_argument("artifact_id")
    downloading.add_argument("local_path")
    downloading.add_argument("--overwrite", action="store_true")
    subparsers.add_parser("serve")
    subparsers.add_parser("daemon-status")
    subparsers.add_parser("daemon-stop")
    batching = subparsers.add_parser("batch")
    calls_src = batching.add_mutually_exclusive_group(required=True)
    calls_src.add_argument("--calls-file", type=Path)
    calls_src.add_argument("--calls-stdin", action="store_true")
    return parser


def load_tool_arguments(args):
    """call-tool arguments from --arguments-stdin or -file."""
    raw = sys.stdin.buffer.read() if args.arguments_stdin \
        else args.arguments_file.read_bytes()
    arguments = json.loads(raw)
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be a JSON object")
    return arguments


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_connector_config()
    global ALLOWED_TOOLS, DAEMON_SOCK
    ALLOWED_TOOLS = config["tools"]
    DAEMON_SOCK = daemon_sock_path(config)
    arguments = None
    calls = None
    if args.command == "call-tool":
        if args.name not in ALLOWED_TOOLS:
            parser.error("Inspect this operation's schema and add its exact name to ALLOWED_TOOLS")
        try:
            arguments = load_tool_arguments(args)
        except ValueError as error:
            parser.error(str(error))
    elif args.command == "batch":
        try:
            calls = load_calls("-" if args.calls_stdin else args.calls_file)
        except ValueError as error:
            parser.error(str(error))
    if args.command in ("upload", "download"):
        # Gate on the connector allowlist before any network
        # setup (M3): upload needs a full-access document tool,
        # download any document tool.
        require_transfer_tools(config["tools"], args.command)
        # Transfer shares the /mcp auth boundary but needs no MCP
        # session and must not queue behind the daemon mutex.
        client = Client(config)
        if args.command == "upload":
            result = upload_file(client, args.local_path,
                                 label=args.label,
                                 retention=args.retention)
        else:
            result = download_artifact(client, args.artifact_id,
                                       args.local_path,
                                       overwrite=args.overwrite)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if args.command == "serve":
        return serve_daemon(config)
    if args.command == "daemon-status":
        print(json.dumps(daemon_request({"command": "status"}, timeout=5)
                         or {"ok": False, "running": False}))
        return 0
    if args.command == "daemon-stop":
        print(json.dumps(daemon_request({"command": "stop"}, timeout=5)
                         or {"ok": False, "running": False}))
        return 0
    if args.command == "call-tool":
        if getattr(args, "ack", False) and ACK_SUPPORTED:
            # Server-side slim ack; stripped server-side. Only enable
            # once the deployed server accepts "_ack" (strict schemas
            # reject unknown fields on older builds).
            arguments = {**arguments, "_ack": True}
        reply = None
        if not os.environ.get("MCP_NO_DAEMON"):
            # Handshake-checked daemon call; a stale daemon is
            # restarted before sending, or after a not-executed
            # rejection, never by replaying a sent call (M2/M5).
            reply = daemon_call(args.name, arguments,
                                config["tools"])
        if reply is not None:
            if "error" in reply:
                print("error: "
                      + _sanitize_text(reply["error"], 512),
                      file=sys.stderr)
                return 1
            shown = present_result(reply["result"])
            out = slim_ack(shown) if args.ack else shown
            print(json.dumps(out, ensure_ascii=False))
            return 1 if reply["result"].get("isError") else 0
    client = Client(config)
    try:
        client.initialize()
        if args.command == "list-tools":
            result = client.send("tools/list", {"cursor": args.cursor} if args.cursor else {})
        elif args.command == "batch":
            results, any_error = run_batch(client, calls)
            for entry in results:
                if "result" in entry:
                    entry["result"] = present_result(entry["result"])
            print(json.dumps(results, ensure_ascii=False))
            return 1 if any_error else 0
        else:
            result = client.send("tools/call", {"name": args.name, "arguments": arguments})
    finally:
        client.close()
    shown = present_result(result)
    out = slim_ack(shown) if getattr(args, "ack", False) else shown
    print(json.dumps(out, ensure_ascii=False))
    return 1 if result.get("isError") else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (McpError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
