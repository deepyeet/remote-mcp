#!/usr/bin/env python3
"""CLI for a remote-mcp instance (one client for every instance, R2).

Installed by deploy/install_client.py into a connector directory:
bin/client.py plus connector.json in the parent directory:
{"provider": "custom.<name>", "endpoint":
"https://<node>.example.ts.net/mcp", "tools": [...]}.
The tools list is the allowlist for that instance. Missing or
invalid connector.json is an error, never a default."""

import argparse
import base64
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request


ACK_SUPPORTED = True  # server deployed 2026-12-18
# Every tool remote-mcp can serve; an instance's connector.json
# tools list (the allowlist) must be a subset. HOST_TOOLS is the
# 42-tool tooling-wave surface (36 legacy + atomic_edit,
# code_search and the four lsp_* tools; code_search/lsp_* are
# additionally gated server-side by code_index/lsp config): an
# existing 36- or 42-tool connector.json keeps working untouched
# against a document-pack server (U1.4, M-17). DOCUMENT_TOOLS is
# the 21 document/job tools of the U1.1 pack registry in
# deterministic tier order. Union: 63 tools.
HOST_TOOLS: set[str] = {
    "exec_command",
    "write_stdin",
    "list_processes",
    "terminate_process",
    "read",
    "search",
    "code_search",
    "lsp_status",
    "lsp_diagnostics",
    "lsp_navigate",
    "lsp_rename",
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
    "atomic_edit",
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
# Endpoint pin: any tailnet by default; set
# REMOTE_MCP_TAILNET_SUFFIX=.your-tailnet.ts.net to pin one tailnet.
TAILNET_SUFFIX = os.environ.get("REMOTE_MCP_TAILNET_SUFFIX", ".ts.net")

# Per-tool HTTP timeouts (seconds), derived from server bounds plus
# transport margin -- the old flat 45s killed wait_for (120s server
# cap), unit_control (60s) and docker_control (timeout+30, max 150s).
# Mirrored in deploy/cli/mcp_lib.py for the CLI subprocess layer; a
# cross-file test keeps the two tables identical.
DEFAULT_TOOL_TIMEOUT = 45
TOOL_TIMEOUTS = {
    "wait_for": 135,        # 120s cap + 15
    "docker_control": 165,  # 120 + 30 server grace + 15
    "unit_control": 75,     # 60s observe cap + 15
    "exec_command": 50,     # 30s yield cap + 20, floored at 45
    "write_stdin": 55,      # 30s yield + 5s stdin wait + 15, floor 45
    "search": 45,           # 20s search budget + margin, floor 45
    "code_search": 45,      # 20s index build budget + margin, floor 45
    "lsp_diagnostics": 75,  # 30s cold start + 20s diag budget + margin
    "lsp_navigate": 75,     # 30s cold start + 30s request budget + margin
    "lsp_rename": 75,       # 30s cold start + 30s request budget + margin
    "http_probe": 45,       # 30s timeout_ms cap + 15, floor 45
}
# Daemon layer: a caller may queue behind in-flight calls when
# every lane is busy (or the long-lane cap is reached), so its
# wait budget is the
# tool timeout plus a queue allowance covering one max-length call
# (165s docker_control < 180s). A queued request that has waited
# longer than the allowance, whose caller has disconnected, or that
# is still queued when the daemon stops is dropped WITHOUT executing
# (see handle()): the caller has already been told outcome-unknown
# and may retry manually, so starting it late would duplicate a
# mutation. Callers must keep the daemon socket open until the reply
# (no half-close): EOF while queued reads as abandonment.
DAEMON_QUEUE_ALLOWANCE = 180
DAEMON_MARGIN = 10
# Keep-alive pool: evict well under the server 120s IdleTimeout and
# under the idle-reuse span probe-keepalive proves (21s), so a pooled
# socket is never reused after an idle gap the probe did not cover.
# MCP_KEEPALIVE is read once at Client construction: a running
# daemon keeps the setting (and pooled connection) of whichever
# caller spawned it. Enable/disable = daemon-stop, then let the next
# call spawn a fresh daemon with/without MCP_KEEPALIVE=1 in its env.
POOL_IDLE_EVICT_SECONDS = 20
POOL_CONNECT_TIMEOUT = 20
# Daemon protocol caps: one JSON line each way, never truncated.
DAEMON_MAX_REQUEST_BYTES = 32 * 1024 * 1024
DAEMON_MAX_REPLY_BYTES = 128 * 1024 * 1024
# Thread bounds enforced at accept: at most DAEMON_MAX_CONNECTIONS
# handler threads exist (partial-line connections included), and at
# most DAEMON_MAX_WORKERS of them may queue/execute tool work, so
# status/stop keep handler capacity while work is queued (a flood
# of partial lines can still fill every slot, but only until the
# read deadline expires them). Excess connections are closed at
# accept; excess tool requests get an immediate busy error (not
# executed, safe to retry).
DAEMON_MAX_CONNECTIONS = 64
DAEMON_MAX_WORKERS = 32
# Per-connection deadlines: a request line must arrive within
# DAEMON_READ_TIMEOUT of connect (local socket, one sendall), and a
# reply must be fully written within DAEMON_REPLY_TIMEOUT, so a
# crashed/slow caller cannot pin a handler thread or the session.
DAEMON_READ_TIMEOUT = 10
DAEMON_REPLY_TIMEOUT = 30
# Status handshake: ensure_daemon only trusts a daemon reporting
# this version; a mismatched (older/newer) daemon is stopped and
# replaced instead of being sent payloads it may not understand.
# Version 4 is the integration union: the tooling wave's lane
# daemon (v3) plus the document pack's allowlist handshake --
# status carries version + daemon_protocol (both this value)
# and the daemon's sorted tool allowlist, work payloads carry
# tools + daemon_protocol, and a mismatch is rejected with
# executed:false before anything runs, so the client can restart
# the stale daemon and retry without replay risk (U1.4 M2).
DAEMON_PROTOCOL_VERSION = 4
DAEMON_PROTOCOL = DAEMON_PROTOCOL_VERSION
# Methods safe to retry on a fresh connection after a transport
# failure that may have delivered the request. A tools/call is
# retryable only when its tool is in PARALLEL_SAFE_TOOLS below;
# every other call that may have run is outcome-unknown.
SAFE_RETRY_METHODS = frozenset({"ping", "initialize", "tools/list"})
# Daemon lanes (U1B): up to LANES independent MCP sessions, one
# leased per request, so a long call no longer blocks short calls.
# MCP_LANES is read once when the daemon starts, clamped 1..8 (the
# server allows 32 concurrent calls in total); MCP_LANES=1
# reproduces the serialized U1A behaviour. At most LANES-1 lanes
# may run long work, so a short call always has somewhere to go.
# Every running `vm exec` holds a lane while it polls for output, and
# the server runs at most 8 commands per principal, so with fewer
# lanes silent commands delay the output of the others.
LANES = 8
# Lanes one parallel read batch may use, so that a wide batch leaves
# lanes for those polls.
BATCH_LANES = 3
LONG_CALL_SECONDS = 10
# Tools safe to run in parallel in one batch and to retry after a
# lost reply: read-only with no side effects. Deliberately absent
# although read-only: http_probe (a GET can have side effects),
# view_image, wait_for, and lsp_diagnostics (an unfiltered check
# advances server-side baseline state, so replaying a lost reply
# would silently drop new=true flags). A Go consistency test requires
# every entry to be ReadOnly in the server Tools() table.
PARALLEL_SAFE_TOOLS = frozenset({
    "read", "read_multiple_files", "tail_file", "file_info",
    "directory_tree", "search", "code_search",
    "lsp_status", "lsp_navigate",
    "git_status", "git_diff", "git_log", "git_show", "git_blame",
    "device_info", "host_overview", "gpu_status", "list_processes",
    "unit_status", "unit_logs", "journal_search",
    "docker_ps", "docker_logs", "docker_stats", "docker_inspect"})
# A pooled socket idle longer than this is not reused for a tool
# outside PARALLEL_SAFE_TOOLS: a stale-socket failure after send
# would surface as a false outcome-unknown for a mutation that
# never ran. Safe tools keep the wider POOL_IDLE_EVICT_SECONDS.
POOL_MUTATING_MAX_IDLE_SECONDS = 5
# A lane whose initialize fails stays cold this long before the
# daemon retries it; requests are served from another lane.
LANE_INIT_RETRY_SECONDS = 30


def _bounded_number(value, default, lo, hi):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return min(hi, max(lo, value))


def tool_timeout(name, arguments=None):
    """HTTP timeout (seconds) for one tools/call, from server bounds."""
    args = arguments if isinstance(arguments, dict) else {}
    if name == "wait_for":
        ms = _bounded_number(args.get("timeout_ms"), 30000, 100, 120000)
        return ms / 1000 + 15
    if name == "docker_control":
        secs = _bounded_number(args.get("timeout_seconds"), 10, 0, 120)
        return secs + 45  # server runs timeout+30; +15 transport
    if name == "exec_command":
        ms = _bounded_number(args.get("yield_time_ms"), 1000, 0, 30000)
        return max(DEFAULT_TOOL_TIMEOUT, ms / 1000 + 20)
    if name == "write_stdin":
        ms = _bounded_number(args.get("yield_time_ms"), 1000, 0, 30000)
        return max(DEFAULT_TOOL_TIMEOUT, ms / 1000 + 25)
    if name == "http_probe":
        ms = _bounded_number(args.get("timeout_ms"), 5000, 100, 30000)
        return max(DEFAULT_TOOL_TIMEOUT, ms / 1000 + 15)
    return TOOL_TIMEOUTS.get(name, DEFAULT_TOOL_TIMEOUT)


def method_timeout(method, params=None):
    if method == "tools/call" and isinstance(params, dict):
        return tool_timeout(params.get("name"),
                            params.get("arguments"))
    return DEFAULT_TOOL_TIMEOUT


def daemon_timeout_for_payload(payload):
    """Unix-socket wait budget for one daemon request."""
    if not isinstance(payload, dict):
        return DEFAULT_TOOL_TIMEOUT + DAEMON_QUEUE_ALLOWANCE
    if payload.get("command") in ("status", "stop"):
        return 5
    if payload.get("command") == "batch":
        calls = payload.get("calls") or []
        total = sum(tool_timeout(c.get("name"), c.get("arguments"))
                    for c in calls if isinstance(c, dict))
        return total + DAEMON_QUEUE_ALLOWANCE + DAEMON_MARGIN
    if payload.get("command") == "list-tools":
        return (DEFAULT_TOOL_TIMEOUT + DAEMON_QUEUE_ALLOWANCE
                + DAEMON_MARGIN)
    return (tool_timeout(payload.get("name"),
                         payload.get("arguments"))
            + DAEMON_QUEUE_ALLOWANCE + DAEMON_MARGIN)


class McpError(RuntimeError):
    """A transport or protocol failure with no automatic replay."""

    def __init__(self, message, http_status=None):
        super().__init__(message)
        self.http_status = http_status


_SURROGATE_LOCK = threading.Lock()
_surrogate_fn = None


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
    tool suffices. A host-only (36/42-tool) config gets neither,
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
    # tests run anywhere (R2). Third-party code of unknown thread
    # safety, and lanes call it concurrently: load it once (path
    # inserted once, not per request) and call it under a module
    # lock.
    global _surrogate_fn
    with _SURROGATE_LOCK:
        if _surrogate_fn is None:
            path = "/opt/muse/skills/custom-connector-setup/bin"
            if path not in sys.path:
                sys.path.insert(0, path)
            from dynamic_credentials import add_surrogate_to_request
            _surrogate_fn = add_surrogate_to_request
        _surrogate_fn(request, provider, allowed_hosts=[host])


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


def daemon_sidecar_path(sock_path, suffix):
    """Per-provider lock/log beside the socket: .<short>-mcp.<suffix>
    (log uses -daemon.log). Derived from the socket name so tests and
    ensure_daemon agree without a config."""
    name = Path(sock_path).name
    stem = name[:-len(".sock")] if name.endswith(".sock") else name
    if suffix == "log":
        return Path(sock_path).parent / f"{stem}-daemon.log"
    return Path(sock_path).parent / f"{stem}.{suffix}"



class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise McpError("MCP endpoint redirected; verify the endpoint before continuing")


class _PreSendError(Exception):
    """Pooled transport failed before any request byte was written;
    the origin cannot have run anything, fallback is safe."""


class _AfterSendError(Exception):
    """Pooled transport failed during/after writing the request;
    delivery is unknown."""


def _connection_lost(error):
    """True for a connection dropped under a request (reset, broken
    pipe, remote disconnect, truncated body), as opposed to a
    timeout or a refusal before anything was sent."""
    reason = getattr(error, "reason", error)
    return isinstance(reason, (
        ConnectionResetError, BrokenPipeError,
        http.client.RemoteDisconnected, http.client.IncompleteRead))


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
    """One MCP session, i.e. one daemon lane. Not thread-safe by
    itself: the daemon leases a lane to exactly one request at a
    time (status/stop bypass lanes), and direct use is
    single-threaded. Keep-alive pooling is opt-in
    (MCP_KEEPALIVE=1) until the :3130 probe passes on the Muse VM;
    the urllib path remains the default and the fallback."""

    def __init__(self, config=None, keepalive=None,
                 strict_pool=False, *, opener=None,
                 base_url=None, add_surrogate=None):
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
        self.proxy_host = None
        self.proxy_port = None
        if opener is None:
            proxy_env = os.environ.get("HTTPS_PROXY")
            if not proxy_env:
                raise McpError(
                    "HTTPS_PROXY is not set; the surrogate proxy is "
                    "required to reach the tailnet endpoint")
            proxy = proxy_env.rsplit(":", 1)[0] + ":3130"
            # Expect-aware opener: transfer bodies get
            # 100-continue sequencing; MCP sends are unaffected
            # (no Expect header, stdlib behavior).
            opener = build_client_opener({"https": proxy})
            parsed_proxy = urllib.parse.urlsplit(proxy)
            self.proxy_host = parsed_proxy.hostname
            self.proxy_port = parsed_proxy.port or 3130
        self.opener = opener
        self.session = None
        self.protocol = "2025-11-25"
        self.sequence = 0
        if keepalive is None:
            keepalive = os.environ.get("MCP_KEEPALIVE") == "1"
        self.keepalive_enabled = bool(keepalive)
        # strict_pool: probe mode -- no urllib fallback, so the probe
        # result honestly reflects the pooled path.
        self.strict_pool = strict_pool
        self._pool_conn = None
        self._pool_last_used = 0.0
        self._pool_disabled = False
        self._pool_conn_factory = None  # tests inject a fake proxy conn
        self.pool_stats = []

    # --- keep-alive pool -------------------------------------------------
    def _pool_available(self):
        return (self.keepalive_enabled and not self._pool_disabled
                and bool(self.proxy_host))

    def _close_pool(self):
        conn, self._pool_conn = self._pool_conn, None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _new_pool_conn(self, timeout, on_conn=None):
        if self._pool_conn_factory is not None:
            conn = self._pool_conn_factory()
        else:
            conn = http.client.HTTPSConnection(
                self.proxy_host, self.proxy_port,
                timeout=min(timeout, POOL_CONNECT_TIMEOUT),
                context=ssl.create_default_context())
        # Hand the connection to the deadline watchdog before
        # connect(): a trickling CONNECT/TLS handshake must be
        # shut down at the send deadline, not merely bounded by
        # per-recv socket timeouts a trickle can reset (M2).
        if on_conn is not None:
            on_conn(conn)
        # CONNECT tunnel to the origin; surrogate material is added
        # only to the tunneled request below, never to CONNECT, so
        # the proxy never sees it. TLS SNI/verification use the
        # tunnel host (http.client wraps with server_hostname=
        # tunnel host) with the default verifying context.
        conn.set_tunnel(self.host, 443, headers={})
        try:
            conn.connect()
        except Exception as error:
            try:
                conn.close()
            except Exception:
                pass
            raise _PreSendError(str(error)) from None
        return conn

    @staticmethod
    def _peer_closed(conn):
        """True if a pooled socket is already closed/unusable before
        sending. Narrows but cannot eliminate the idle-close race;
        a close after this check surfaces as _AfterSendError."""
        sock = getattr(conn, "sock", None)
        if sock is None:
            return True
        try:
            readable, _, _ = select.select([sock], [], [], 0)
            if not readable:
                return False
            sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except (OSError, ValueError):
            # SSLSocket rejects MSG_PEEK flags with ValueError;
            # readable + unpeekable still means do not reuse.
            return True
        # Readable before send = orderly FIN or framing desync;
        # either way this connection must not be reused.
        return True

    def _acquire_pool_conn(self, timeout, max_idle=None,
                           on_conn=None):
        if max_idle is None:
            max_idle = POOL_IDLE_EVICT_SECONDS
        conn = self._pool_conn
        if conn is not None:
            idle = time.monotonic() - self._pool_last_used
            if idle > max_idle or self._peer_closed(conn):
                self._close_pool()
                conn = None
        if conn is not None:
            if on_conn is not None:
                on_conn(conn)
            return conn, True
        conn = self._new_pool_conn(timeout, on_conn=on_conn)
        self._pool_conn = conn
        return conn, False

    @staticmethod
    def _shutdown_conn(conn):
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    @staticmethod
    def _start_deadline_watchdog(deadline, get_sock):
        """Shut the socket down at `deadline`; return a done Event
        the caller sets when the operation finishes.

        Polls get_sock() after the deadline because the socket may
        not exist yet when the watchdog is armed (pooled connect
        creates it inside connect()). A per-recv timeout alone
        cannot bound a trickle: each byte inside the timeout
        resets it. Shutdown is what ends the blocked recv."""
        done = threading.Event()

        def watch():
            if done.wait(max(0.0, deadline - time.monotonic())):
                return
            while not done.is_set():
                try:
                    sock = get_sock()
                except Exception:
                    sock = None
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                done.wait(0.02)

        thread = threading.Thread(target=watch, daemon=True)
        thread.start()
        return done

    @staticmethod
    def _response_sock(response):
        """Best-effort socket under a urllib/http.client response
        (addinfourl -> HTTPResponse.fp -> BufferedReader.raw ->
        SocketIO._sock), or None for fakes. Used only to enforce
        the overall deadline on the response-body read; the
        urllib connect/header phase exposes no socket handle, so
        a trickle there remains bounded only by the per-recv
        timeout (known residual, recorded in STATE)."""
        seen = set()
        queue = [response]
        while queue:
            obj = queue.pop(0)
            if obj is None or id(obj) in seen:
                continue
            seen.add(id(obj))
            for attr in ("_sock", "sock"):
                sock = getattr(obj, attr, None)
                if sock is not None and hasattr(sock, "shutdown"):
                    return sock
            for attr in ("fp", "raw", "_fp"):
                child = getattr(obj, attr, None)
                if child is not None:
                    queue.append(child)
        return None

    def _send_pooled(self, method, encoded, headers, request_id,
                     notification, timeout, tool=None,
                     deadline=None):
        # Overall monotonic deadline for connect+request+response:
        # the tool timeout is a budget, not a per-recv idle
        # allowance that a trickling stream could extend
        # indefinitely (M2). send() computes one deadline shared
        # by the pooled attempt and any retry; the watchdog is
        # armed before connect so a trickling CONNECT/TLS phase
        # ends at the same deadline as headers/body/stream.
        if deadline is None:
            deadline = time.monotonic() + timeout
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _PreSendError("pooled send deadline exceeded")
        # Reuse a pooled socket for a tool outside
        # PARALLEL_SAFE_TOOLS only while it is freshly idle;
        # otherwise connect fresh, so a silently dropped idle
        # socket cannot turn a never-run mutation into a false
        # outcome-unknown.
        max_idle = (POOL_IDLE_EVICT_SECONDS
                    if tool is None or tool in PARALLEL_SAFE_TOOLS
                    else POOL_MUTATING_MAX_IDLE_SECONDS)
        holder = {}
        done = self._start_deadline_watchdog(
            deadline,
            lambda: getattr(holder.get("conn"), "sock", None))
        try:
            conn, reused = self._acquire_pool_conn(
                remaining, max_idle,
                on_conn=lambda c: holder.__setitem__("conn", c))
            if time.monotonic() >= deadline:
                # Connect consumed the whole budget; nothing was
                # written, so this is pre-send, not
                # outcome-unknown. send() will not fall back to
                # urllib past the shared deadline.
                self._close_pool()
                raise _PreSendError(
                    "pooled connect exceeded deadline")
            if getattr(conn, "sock", None) is not None:
                try:
                    conn.sock.settimeout(
                        max(0.0, deadline - time.monotonic()))
                except OSError:
                    pass
            return self._send_pooled_inner(
                conn, reused, method, encoded, headers, request_id,
                notification, deadline)
        finally:
            done.set()

    def _send_pooled_inner(self, conn, reused, method, encoded,
                           headers, request_id, notification,
                           deadline):
        try:
            conn.request("POST", "/mcp", body=encoded, headers=headers)
            response = conn.getresponse()
        except Exception as error:
            self._close_pool()
            raise _AfterSendError(str(error)) from None
        status = response.status
        will_close = bool(getattr(response, "will_close", False))
        self.pool_stats.append({
            "method": method, "status": status, "reused": reused,
            "will_close": will_close, "connection": id(conn)})
        # Adopt a session id only from a successful initialize; an
        # error response carrying a bogus header must not poison
        # the session until 404 recovery.
        if method == "initialize" and 200 <= status < 300:
            if session := response.headers.get("Mcp-Session-Id"):
                if not all(33 <= ord(c) <= 126 for c in session):
                    self._close_pool()
                    raise McpError("MCP server returned an invalid session header")
                self.session = session
        consumed = False
        try:
            if 300 <= status < 400:
                self._close_pool()
                self._pool_disabled = True
                raise McpError("MCP endpoint redirected; verify the endpoint before continuing")
            if status >= 400:
                response.read()
                consumed = True
                raise McpError(
                    f"MCP returned HTTP {status}; the operation was not replayed",
                    http_status=status)
            if notification:
                response.read()
                consumed = True
                if status != 202:
                    raise McpError("MCP server did not accept the initialization notification")
                return None
            result, consumed = self._read_result(
                response, request_id, drain=True, conn=conn,
                deadline=deadline)
            return result
        except McpError:
            raise
        except Exception as error:
            self._close_pool()
            raise _AfterSendError(str(error)) from None
        finally:
            if self._pool_conn is conn:
                if will_close:
                    # Keep-alive not honored by proxy/server: stop
                    # pooling for this session, urllib fallback next.
                    self._pool_disabled = True
                    self._close_pool()
                elif not consumed:
                    self._close_pool()
                else:
                    self._pool_last_used = time.monotonic()

    def _surrogate_headers(self, headers, encoded):
        """Headers for the tunneled origin request, including fresh
        surrogate material (generated per request, in memory only)."""
        request = urllib.request.Request(
            self.endpoint, data=encoded, headers=dict(headers),
            method="POST")
        self._add_surrogate(request, self.provider, self.host)
        pooled = dict(request.header_items())
        # http.client would otherwise auto-send Host: <proxy>.
        pooled["Host"] = self.host
        pooled["Connection"] = "keep-alive"
        return pooled

    # --- core send -------------------------------------------------------
    def send(self, method, params, *, notification=False,
             timeout=None):
        # timeout override caps housekeeping (daemon keepalive ping,
        # daemon-start initialize) well under the tool budget so it
        # cannot hold a lane / cold start for ~135s (M5/M6).
        if timeout is None:
            timeout = method_timeout(method, params)
        # One monotonic deadline for the whole send() (M2): the
        # pooled attempt, a pre-send urllib fallback, and a
        # safe-call retry all share this budget, passing remaining
        # time rather than a fresh full timeout. Each initialize
        # leg is its own send(), so a leg cap bounds that leg
        # including its retry. Nothing is (re)sent once the
        # deadline has passed.
        deadline = time.monotonic() + timeout

        def remaining():
            return deadline - time.monotonic()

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
        tool = (params.get("name")
                if method == "tools/call" and isinstance(params, dict)
                else None)
        # A lost reply may be retried automatically only for safe
        # methods and PARALLEL_SAFE_TOOLS calls (invariant 7);
        # everything else stays outcome-unknown. One retry total
        # across the pooled and urllib paths.
        retryable = (method in SAFE_RETRY_METHODS
                     or tool in PARALLEL_SAFE_TOOLS)
        retried = False
        if self._pool_available():
            try:
                pooled = self._surrogate_headers(headers, encoded)
                return self._send_pooled(
                    method, encoded, pooled, request_id,
                    notification, timeout, tool=tool,
                    deadline=deadline)
            except _PreSendError:
                self._pool_disabled = True
                self._close_pool()
                if self.strict_pool:
                    raise McpError(
                        "keep-alive probe: pooled connection failed "
                        "before send; do not enable MCP_KEEPALIVE") from None
                if remaining() <= 0:
                    # Connect consumed the budget; a urllib
                    # fallback now would send after the deadline.
                    # Nothing was written, so this is not
                    # outcome-unknown.
                    raise McpError(
                        "MCP request exceeded its overall deadline "
                        "before send; not executed") from None
                # Nothing reached the origin: fall through to urllib.
            except _AfterSendError:
                self._pool_disabled = True
                self._close_pool()
                if (self.strict_pool or not retryable
                        or remaining() <= 0):
                    raise McpError(
                        "MCP request did not complete; check any "
                        "write before retrying") from None
                if method == "initialize":
                    self.session = None
                # Safe call: retry once on the urllib path below
                # with a fresh request id and the remaining budget.
                retried = True
                self.sequence += 1
                request_id = self.sequence
                body["id"] = request_id
                encoded = json.dumps(body).encode()
                if self.session:
                    headers["Mcp-Session-Id"] = self.session
                else:
                    headers.pop("Mcp-Session-Id", None)
        while True:
            if remaining() <= 0:
                raise McpError(
                    "MCP request exceeded its overall deadline; "
                    "check any write before retrying")
            request = urllib.request.Request(
                self.endpoint, data=encoded, headers=headers,
                method="POST")
            self._add_surrogate(request, self.provider, self.host)
            if remaining() <= 0:
                # Generic wording: on a retry iteration an earlier
                # attempt may already have reached the origin.
                raise McpError(
                    "MCP request exceeded its overall deadline "
                    "before send; check any write before retrying")
            try:
                with self.opener.open(request,
                                      timeout=remaining()) as response:
                    if (method == "initialize"
                            and 200 <= response.status < 300):
                        if session := response.headers.get(
                                "Mcp-Session-Id"):
                            if not all(33 <= ord(c) <= 126
                                       for c in session):
                                raise McpError(
                                    "MCP server returned an invalid "
                                    "session header")
                            self.session = session
                    if notification and response.status == 202:
                        return None
                    if notification:
                        raise McpError(
                            "MCP server did not accept the "
                            "initialization notification")
                    # Overall deadline on the body/event-stream
                    # read: the watchdog shuts the socket at the
                    # deadline so an SSE/JSON trickle inside every
                    # per-recv timeout cannot pin the lane. The
                    # urllib connect/header phase before this
                    # point exposes no socket handle and stays
                    # per-recv bounded only (known residual).
                    done = self._start_deadline_watchdog(
                        deadline,
                        lambda: self._response_sock(response))
                    try:
                        return self.read_result(
                            response, request_id, deadline=deadline)
                    finally:
                        done.set()
            except urllib.error.HTTPError as error:
                raise McpError(
                    f"MCP returned HTTP {error.code}; the operation "
                    "was not replayed",
                    http_status=error.code) from None
            except (urllib.error.URLError, TimeoutError, OSError,
                    http.client.HTTPException) as error:
                # Retry only a connection lost under a safe call,
                # never a timeout (the server may still be working
                # and a retry would double the wait) and never a
                # call outside PARALLEL_SAFE_TOOLS. The retry
                # shares this send()'s deadline (M2).
                if (retryable and not retried
                        and _connection_lost(error)
                        and remaining() > 0):
                    retried = True
                    if method == "initialize":
                        self.session = None
                    self.sequence += 1
                    request_id = self.sequence
                    body["id"] = request_id
                    encoded = json.dumps(body).encode()
                    if self.session:
                        headers["Mcp-Session-Id"] = self.session
                    else:
                        headers.pop("Mcp-Session-Id", None)
                    continue
                raise McpError(
                    "MCP request did not complete; check any write "
                    "before retrying") from None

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

    @staticmethod
    def _arm_deadline(conn, deadline):
        """Set the socket timeout to the time left until the
        overall deadline; raise McpError once it has passed. The
        per-recv timeout alone would let a trickling stream extend
        a call past its budget indefinitely, so this pairs with
        the deadline watchdog's shutdown. `conn` is a pooled
        connection or a bare socket (urllib response)."""
        if deadline is None:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise McpError(
                "MCP request exceeded its overall deadline; "
                "check any write before retrying")
        sock = getattr(conn, "sock", None) if conn is not None else None
        if sock is None and conn is not None and hasattr(
                conn, "settimeout"):
            sock = conn
        if sock is not None:
            try:
                sock.settimeout(remaining)
            except OSError:
                pass

    @classmethod
    def _read_result(cls, response, request_id, drain=False, conn=None,
                     deadline=None):
        """(result, fully_consumed). A pooled connection is reusable
        only when the response was consumed to EOF/framing end,
        including trailing SSE notifications after the result."""
        # Urllib path passes no conn; arm against the response's
        # own socket so the deadline bounds body reads there too.
        arm = conn if conn is not None else cls._response_sock(
            response)
        content_type = response.headers.get_content_type()
        if content_type == "application/json":
            cls._arm_deadline(arm, deadline)
            result = cls.decode(response.read(), request_id)
            cls._arm_deadline(arm, deadline)
            if result is None:
                raise McpError("MCP returned the wrong request ID")
            return result, True
        if content_type != "text/event-stream":
            raise McpError("MCP returned an unsupported content type")
        data = []
        while True:
            cls._arm_deadline(arm, deadline)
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
                    if not drain:
                        return result, False
                    return result, cls._drain(response, conn)

    @staticmethod
    def _drain(response, conn, drain_seconds=2):
        # Overall drain deadline, not a per-line idle timeout:
        # trailing lines trickling in must not extend it.
        deadline = time.monotonic() + drain_seconds
        sock = getattr(conn, "sock", None) if conn is not None else None
        previous = None
        if sock is not None:
            try:
                previous = sock.gettimeout()
            except OSError:
                previous = None
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                if sock is not None:
                    try:
                        sock.settimeout(remaining)
                    except OSError:
                        pass
                if not response.readline():
                    return True
        except Exception:
            return False
        finally:
            if sock is not None and previous is not None:
                try:
                    sock.settimeout(previous)
                except OSError:
                    pass

    @classmethod
    def read_result(cls, response, request_id, deadline=None):
        result, _consumed = cls._read_result(
            response, request_id, deadline=deadline)
        return result

    def call_tool(self, name, arguments):
        """tools/call with one session-expired (HTTP 404) re-init
        replay. A 404 proves the tool did not run; every other
        failure is outcome-unknown and never replayed."""
        try:
            return self.send("tools/call",
                             {"name": name, "arguments": arguments})
        except McpError as error:
            if error.http_status != 404 and "HTTP 404" not in str(error):
                raise
        self.session = None
        self.initialize()
        return self.send("tools/call",
                         {"name": name, "arguments": arguments})

    def list_tools(self, cursor=None):
        params = {"cursor": cursor} if cursor else {}
        try:
            return self.send("tools/list", params)
        except McpError as error:
            if error.http_status != 404 and "HTTP 404" not in str(error):
                raise
        self.session = None
        self.initialize()
        return self.send("tools/list", params)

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
        session, self.session = self.session, None
        if session and self._pool_conn is not None:
            conn = self._pool_conn
            try:
                headers = {"MCP-Protocol-Version": self.protocol,
                           "Mcp-Session-Id": session}
                request = urllib.request.Request(
                    self.endpoint, method="DELETE", headers=headers)
                self._add_surrogate(request, self.provider, self.host)
                pooled = dict(request.header_items())
                pooled["Host"] = self.host
                pooled["Connection"] = "close"
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(15)
                conn.request("DELETE", "/mcp", headers=pooled)
                response = conn.getresponse()
                response.read()
            except Exception:
                pass
            self._close_pool()
            return
        self._close_pool()
        if not session:
            return
        request = urllib.request.Request(self.endpoint, method="DELETE", headers={
            "MCP-Protocol-Version": self.protocol,
            "Mcp-Session-Id": session,
        })
        self._add_surrogate(request, self.provider, self.host)
        try:
            with self.opener.open(request, timeout=15):
                pass
        except Exception:
            pass

    def initialize(self, timeout=None):
        # Clear any stale session first (M3): if a previous
        # initialize adopted a session but its notification leg
        # or protocol validation then failed, the retry must not
        # send the old Mcp-Session-Id on the new initialize --
        # a server rejecting that would wedge the lane forever.
        # Each leg is a send() capped at `timeout` including its
        # own retry (M2).
        self.session = None
        result = self.send("initialize", {
            "protocolVersion": self.protocol,
            "capabilities": {},
            "clientInfo": {"name": "muse-custom-connector", "version": "1"},
        }, timeout=timeout)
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
        self.send("notifications/initialized", {}, notification=True,
                  timeout=timeout)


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


def validate_calls(calls):
    """Validate a batch calls list (file or daemon payload alike).

    A JSON list of {"name": ..., "arguments": {...}}, capped at 64;
    every name must be allowlisted; arguments defaults to {}.
    """
    if not isinstance(calls, list) or not calls:
        raise ValueError("calls must be a nonempty JSON list")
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


def load_calls(path):
    """Read and validate a batch calls file before connecting."""
    raw = sys.stdin.buffer.read() if str(path) == "-" else Path(path).read_bytes()
    return validate_calls(json.loads(raw))


def run_batch(client, calls, fail_fast=False, should_continue=None):
    """Run calls sequentially on one session (one lane). Parallel
    read batches go through run_parallel_reads instead. A failed
    call becomes an error entry; without
    fail_fast the rest still run, with fail_fast execution stops
    after the first error entry (isError result or exception) and
    later calls are not sent. should_continue, when given, is
    checked before each call: the daemon passes a caller-present /
    not-stopping check so an abandoned batch does not keep sending
    later mutations after its caller gave up (B1). Returns
    (results, any_error); results may be shorter than calls."""
    results = []
    any_error = False
    for call in calls:
        if should_continue is not None and not should_continue():
            any_error = True
            break
        entry, failed = _call_entry(client, call)
        results.append(entry)
        any_error = any_error or failed
        if failed and fail_fast:
            break
    return results, any_error


# --- daemon lanes ------------------------------------------------------
# A lane is one Client with its own MCP session, protocol state,
# request counter and optional pooled connection. The daemon owns
# up to LANES lanes and a request leases exactly one, so a build or
# vm wait no longer blocks other vm calls. Invariants: a Client is
# used by one thread at a time; an HTTP 404 re-initializes only the
# lane that saw it (call_tool is per-Client); once sent, a request
# never moves to another lane; a batch with any call outside
# PARALLEL_SAFE_TOOLS runs in order on one lane; results keep input
# order and one failure does not hide the others; every U1A drop
# rule still holds for work queued waiting for a lane.

_LONG_TOOLS = frozenset({
    "wait_for", "docker_control", "unit_control",
    "lsp_diagnostics", "lsp_navigate", "lsp_rename",
})
_YIELD_TOOLS = frozenset({"exec_command", "write_stdin"})


def _single_call_is_long(name, arguments):
    if name in _LONG_TOOLS:
        return True
    if name in _YIELD_TOOLS and isinstance(arguments, dict):
        ms = arguments.get("yield_time_ms")
        return (isinstance(ms, (int, float))
                and not isinstance(ms, bool)
                and ms > LONG_CALL_SECONDS * 1000)
    return False


def is_long(payload):
    """True if a daemon payload counts against the long-lane cap:
    wait_for/docker_control/unit_control, lsp_diagnostics/lsp_navigate/
    lsp_rename (30s cold start + 20-30s budget must not take the reserve
    lane), exec_command/write_stdin yielding over LONG_CALL_SECONDS, or
    a batch containing one of those or more than 8 calls."""
    if not isinstance(payload, dict):
        return False
    if payload.get("command") == "batch":
        calls = payload.get("calls")
        if not isinstance(calls, list):
            return False
        return len(calls) > 8 or any(
            isinstance(call, dict) and _single_call_is_long(
                call.get("name"), call.get("arguments"))
            for call in calls)
    if payload.get("command") in ("status", "stop", "list-tools"):
        return False
    return _single_call_is_long(payload.get("name"),
                                payload.get("arguments"))


def lane_count_from_env(environ=None):
    """MCP_LANES, read once when the daemon starts, clamped 1..8."""
    raw = (os.environ if environ is None else environ).get("MCP_LANES")
    try:
        return min(8, max(1, int(raw)))
    except (TypeError, ValueError):
        return LANES


class LeaseAborted(Exception):
    """Queued work dropped unexecuted; .reason is "stopping",
    "abandoned" or "expired" (the U1A drop rules)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class LaneUnavailable(McpError):
    """No lane could be initialized; nothing was executed."""


class _Lane:
    __slots__ = ("client", "index", "ready", "busy", "long",
                 "cold_until")

    def __init__(self, client, index):
        self.client = client
        self.index = index
        self.ready = False
        self.busy = False
        self.long = False
        self.cold_until = 0.0


class LanePool:
    """Up to `size` lanes from `factory` (one Client each).

    Lane objects are created up front but only lane 0 is
    initialized at daemon startup; the others initialize on first
    use, capped at 20s per leg. A lane whose initialize fails
    stays cold for LANE_INIT_RETRY_SECONDS and requests are served
    from another lane; LaneUnavailable only if no lane is usable.
    If the factory returns the same Client twice the pool
    collapses to the distinct clients: one Client, one thread.
    """

    def __init__(self, factory, size):
        self._factory = factory
        self._cond = threading.Condition()
        self._lanes = []
        seen = set()
        for index in range(min(8, max(1, int(size)))):
            try:
                client = factory()
            except Exception:
                if index == 0:
                    raise
                lane = _Lane(None, index)
                lane.cold_until = (time.monotonic()
                                   + LANE_INIT_RETRY_SECONDS)
                self._lanes.append(lane)
                continue
            if id(client) in seen:
                break
            seen.add(id(client))
            self._lanes.append(_Lane(client, index))
        self.size = len(self._lanes)
        # Short (non-long) requests currently queued in lease().
        # A long lease (or an extra-lane lease) must not take the
        # last usable lane while one is queued, or repeated long
        # arrivals starve it to queue-allowance expiry (M1).
        self._short_waiters = 0

    @property
    def long_cap(self):
        # At most LANES-1 lanes run long work; a single lane must
        # still run long calls (MCP_LANES=1 is today's behaviour).
        return self.size - 1 if self.size > 1 else 1

    def initialize_first(self, timeout=20):
        """Initialize lane 0 at daemon startup (cold-start path)."""
        lane = self._lanes[0]
        with self._cond:
            lane.busy = True
        try:
            self._initialize(lane, timeout=timeout)
        finally:
            self.release(lane)
        return lane

    def _initialize(self, lane, timeout=20):
        """Initialize one leased lane; caller holds no pool lock.
        On failure the lane goes cold and the error propagates."""
        try:
            if lane.client is None:
                candidate = self._factory()
                if any(other is not lane
                       and other.client is candidate
                       for other in self._lanes):
                    raise LaneUnavailable(
                        "lane factory returned a Client already "
                        "in use by another lane")
                lane.client = candidate
            lane.client.initialize(timeout=timeout)
        except Exception:
            with self._cond:
                lane.ready = False
                lane.cold_until = (time.monotonic()
                                   + LANE_INIT_RETRY_SECONDS)
            raise
        with self._cond:
            lane.ready = True
            lane.cold_until = 0.0

    def try_mark_long(self, lane):
        """Count an already-leased lane against the long cap.

        Used when a parallel batch widens onto extra lanes: the
        primary worker is long-duration work too, so it must be
        inside the cap before extras are leased, or batch+wait
        composition fills every lane (M1). False means the cap
        is full and the batch must not widen."""
        with self._cond:
            if lane.long:
                return True
            long_busy = sum(1 for other in self._lanes
                            if other.busy and other.long)
            if long_busy >= self.long_cap:
                return False
            lane.long = True
            return True

    def _pick_locked(self, long, exclude=(), leave_one_free=False,
                     ready_only=False, guard_short_waiters=False):
        """Mark and return an idle lane, or None. Caller holds the
        condition lock. Ready lanes first, then cold lanes whose
        retry time has come."""
        if long:
            long_busy = sum(1 for lane in self._lanes
                            if lane.busy and lane.long)
            if long_busy >= self.long_cap:
                return None
        free = [lane for lane in self._lanes if not lane.busy]
        now = time.monotonic()
        # Usable = a short call could actually take it now: ready,
        # or cold with its retry time reached. A cold init-failed
        # lane is not a reserve (M1). ready_only pickers (keepalive)
        # count only ready lanes, so they never take the last
        # ready lane leaving a cold lane as the "reserve".
        # Excluded lanes still count: exclusion binds only this
        # picker (e.g. keepalive's visited set); a short lease can
        # still take an excluded lane.
        usable = [lane for lane in free
                  if lane.ready
                  or (not ready_only and lane.cold_until <= now)]
        if leave_one_free and len(usable) <= 1:
            return None
        if ((long or guard_short_waiters)
                and self._short_waiters > 0 and len(usable) <= 1):
            # A queued short waiter gets the last usable lane;
            # this lease queues instead of jumping it (M1).
            return None
        for want_ready in ((True,) if ready_only else (True, False)):
            for lane in free:
                if lane.index in exclude or lane.ready != want_ready:
                    continue
                if not lane.ready and lane.cold_until > now:
                    continue
                lane.busy = True
                lane.long = bool(long)
                return lane
        return None

    def lease(self, long, check=None):
        """Lease one lane, blocking until one is free.

        check(), when given, is called every 100ms while queued
        and returns a LeaseAborted reason ("stopping", "abandoned"
        or "expired") or None; queued work that aborts is never
        executed. Raises LaneUnavailable if every lane failed to
        initialize and none is busy serving other work."""
        registered = False
        try:
            while True:
                if check is not None:
                    reason = check()
                    if reason:
                        raise LeaseAborted(reason)
                with self._cond:
                    if registered:
                        # Deregister and pick under the same lock
                        # hold: a newcomer cannot interleave, and
                        # the guard in _pick_locked now counts
                        # only other short waiters.
                        self._short_waiters -= 1
                        registered = False
                    lane = self._pick_locked(long)
                    if lane is None:
                        if (not any(l.busy for l in self._lanes)
                                and self._short_waiters == 0):
                            raise LaneUnavailable(
                                "no daemon lane could initialize; "
                                "not executed")
                        if not long and not registered:
                            self._short_waiters += 1
                            registered = True
                        self._cond.wait(0.1)
                        continue
                if lane.ready:
                    return lane
                try:
                    self._initialize(lane)
                except Exception:
                    self.release(lane)
                    continue  # another lane may serve this request
                return lane
        finally:
            if registered:
                with self._cond:
                    self._short_waiters -= 1
                    self._cond.notify_all()

    def try_lease_extra(self, exclude=(), leave_one_free=True,
                        ready_only=False, long=False):
        """A lane or None, without waiting for one to free up.
        Never takes the last usable lane (leave_one_free), so a
        parallel batch or the keepalive ping cannot starve a
        short call. long=True counts the extra worker against
        the long cap (parallel batch workers are long-duration
        work, M1). A cold lane is initialized here; on failure
        it goes cold and the next candidate is tried."""
        while True:
            with self._cond:
                lane = self._pick_locked(
                    long, exclude=exclude,
                    leave_one_free=leave_one_free,
                    ready_only=ready_only,
                    guard_short_waiters=True)
            if lane is None:
                return None
            if lane.ready:
                return lane
            try:
                self._initialize(lane)
            except Exception:
                self.release(lane)
                exclude = tuple(exclude) + (lane.index,)
                continue
            return lane

    def release(self, lane):
        with self._cond:
            lane.busy = False
            lane.long = False
            self._cond.notify_all()

    def status(self):
        with self._cond:
            return {
                "total": self.size,
                "ready": sum(1 for l in self._lanes if l.ready),
                "busy": sum(1 for l in self._lanes if l.busy),
                "long_busy": sum(1 for l in self._lanes
                                 if l.busy and l.long),
            }

    def any_keepalive(self):
        return any(getattr(l.client, "keepalive_enabled", False)
                   for l in self._lanes if l.client is not None)

    def any_session(self):
        return any(getattr(l.client, "session", None)
                   for l in self._lanes if l.client is not None)

    def close_all(self, timeout=15):
        """Close lanes in parallel inside one deadline, so daemon
        shutdown stays inside ensure_daemon's 45s wait even with
        eight lanes. Waits briefly for a busy lane (keepalive) to
        release; a lane still busy at the deadline is left for
        process exit rather than closed under its user."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while (any(l.busy for l in self._lanes)
                   and time.monotonic() < deadline - 1):
                self._cond.wait(0.1)
            lanes = [l for l in self._lanes
                     if not l.busy and l.client is not None]
            for lane in lanes:
                lane.ready = False
        threads = []
        for lane in lanes:
            thread = threading.Thread(
                target=self._close_lane, args=(lane,), daemon=True)
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))

    @staticmethod
    def _close_lane(lane):
        try:
            lane.client.close()
        except Exception:
            pass


def _call_entry(client, call):
    """One batch call as a result entry; (entry, failed)."""
    try:
        if hasattr(client, "call_tool"):
            result = client.call_tool(call["name"],
                                      call["arguments"])
        else:
            result = client.send("tools/call", {
                "name": call["name"],
                "arguments": call["arguments"]})
        entry = {"name": call["name"], "result": result}
        return entry, bool(result.get("isError"))
    except Exception as error:  # per-call isolation
        return {"name": call["name"], "error": str(error)}, True


def batch_is_parallel(calls, fail_fast=False):
    """A batch runs in parallel only with two or more calls, all
    in PARALLEL_SAFE_TOOLS, and fail_fast off."""
    return (not fail_fast and len(calls) >= 2 and all(
        call["name"] in PARALLEL_SAFE_TOOLS for call in calls))


def payload_lease_is_long(payload):
    """Lease classification for a daemon payload: is_long(), plus
    any parallel batch. A parallel batch's workers are
    long-duration work in composition even at 8 calls (8 slow
    reads block as long as a >8 batch), so the batch leases as
    long and every worker counts against the long cap; otherwise
    batch + wait_for fills every lane and a short call queues
    behind both (M1). Malformed batches classify by is_long
    alone and are rejected later in execute()."""
    if is_long(payload):
        return True
    if not isinstance(payload, dict):
        return False
    if payload.get("command") != "batch":
        return False
    if payload.get("fail_fast") is True:
        return False
    calls = payload.get("calls")
    return (isinstance(calls, list) and len(calls) >= 2 and all(
        isinstance(call, dict)
        and call.get("name") in PARALLEL_SAFE_TOOLS
        for call in calls))


def run_parallel_reads(pool, lane, calls, should_continue=None):
    """Run an all-PARALLEL_SAFE_TOOLS batch across lanes.

    The leased lane and any extra lanes (never the last usable
    one, and every worker counted against the long cap, M1)
    pull the next index from a shared counter and store results
    by index, so results keep input order and one failure does
    not hide the others. should_continue is checked before each
    call is pulled: an abandoned batch stops sending new calls,
    in-flight calls finish, and the results are the completed
    prefix. Extra lanes are released here; the leased lane is the
    caller's to release. Returns (results, any_error)."""
    workers = [lane]
    # The primary worker counts against the long cap before any
    # extra is leased. If the cap is already full (other long
    # work), do not widen: run in order on the leased lane rather
    # than taking lanes the reserve rule promised to short calls.
    if pool.try_mark_long(lane):
        while len(workers) < min(len(calls), pool.size, BATCH_LANES):
            extra = pool.try_lease_extra(long=True)
            if extra is None:
                break
            workers.append(extra)
    results = {}
    state = {"next": 0, "any_error": False}
    lock = threading.Lock()

    def work(worker_lane):
        while True:
            if should_continue is not None and not should_continue():
                with lock:
                    state["any_error"] = True
                return
            with lock:
                index = state["next"]
                if index >= len(calls):
                    return
                state["next"] += 1
            entry, failed = _call_entry(worker_lane.client,
                                        calls[index])
            with lock:
                results[index] = entry
                state["any_error"] = state["any_error"] or failed

    threads = [threading.Thread(target=work, args=(extra,),
                                 daemon=True)
               for extra in workers[1:]]
    try:
        for thread in threads:
            thread.start()
        work(lane)
        for thread in threads:
            thread.join()
    finally:
        for extra in workers[1:]:
            pool.release(extra)
    return ([results[i] for i in sorted(results)],
            state["any_error"])


# --- persistent daemon -------------------------------------------------
# One long-lived process holds up to LANES MCP sessions (lanes) so
# interactive calls skip initialize/close (~6s on a slow path) and
# a long call does not block short ones. CLI talks to it over a
# Unix socket in the workspace; if no daemon answers, calls go
# direct. Dispatch is threaded: status/stop never wait behind an
# in-flight call. Singleton correctness: an flock lockfile held
# for the daemon's lifetime plus inode-verified socket cleanup, so
# a second daemon can neither steal nor unlink the live socket.
DAEMON_SOCK = None  # set from connector.json in main()


# write_stdin arguments that cannot change anything on the server. An
# argument not listed here makes the call mutating.
_POLL_READ_ARGS = frozenset({
    "session_id", "since_offset", "coalesce_ms", "yield_time_ms",
    "max_output_bytes", "wait_for_exit", "output_mode", "clean_ansi",
    "_ack"})
# Arguments that act on the process; harmless only when empty.
_POLL_ACTION_ARGS = frozenset({
    "chars", "signal", "close_stdin", "rows", "cols"})


def _is_idempotent_poll(payload):
    """True for a write_stdin that only reads from since_offset: the
    server removes nothing, so repeating it is safe."""
    args = payload.get("arguments")
    if payload.get("name") != "write_stdin" or not isinstance(args, dict):
        return False
    offset = args.get("since_offset")
    if (isinstance(offset, bool) or not isinstance(offset, int)
            or offset < 0):
        return False
    if set(args) - _POLL_READ_ARGS - _POLL_ACTION_ARGS:
        return False
    return not any(args.get(key) for key in _POLL_ACTION_ARGS)


def _payload_is_mutating(payload):
    """True if a lost daemon reply must never fall back to a direct
    call (the work may already have run)."""
    if not isinstance(payload, dict):
        return True
    if "name" in payload:
        return not _is_idempotent_poll(payload)
    return payload.get("command") == "batch"


def daemon_request(payload, timeout=None):
    """Send one JSON line to the daemon; return parsed reply or None.

    None means the daemon was unreachable before the request was
    sent (or the request was a safe probe/list), so a direct call
    is safe. A mutating request whose reply is lost after sending
    raises McpError instead: outcome unknown, never replayed.
    """
    if DAEMON_SOCK is None or not DAEMON_SOCK.exists():
        return None
    if timeout is None:
        timeout = daemon_timeout_for_payload(payload)
    # Encode before connecting: a serialization failure is then
    # provably unsent, never outcome-unknown.
    encoded = json.dumps(payload).encode() + b"\n"
    sent = False
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(DAEMON_SOCK))
            # Mark sent BEFORE sendall (B3): a send failure can race
            # delivery of the full line, so a mutating payload must
            # fail outcome-unknown, never fall back to a direct
            # replay. Only a connect failure is provably unsent.
            sent = True
            sock.sendall(encoded)
            chunks = []
            total = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("daemon reply deadline")
                sock.settimeout(remaining)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > DAEMON_MAX_REPLY_BYTES:
                    if not _payload_is_mutating(payload):
                        return None  # safe list/probe: direct retry
                    raise McpError(
                        "daemon reply exceeded size cap; "
                        "outcome unknown, not replayed")
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
        data = b"".join(chunks).split(b"\n")[0]
        if not data:
            raise ValueError("empty daemon reply")
        return json.loads(data)
    except McpError:
        raise
    except (OSError, ValueError):
        if sent and _payload_is_mutating(payload):
            raise McpError(
                "daemon reply lost after send; outcome unknown, "
                "not replayed") from None
        return None


def _socket_connectable(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            sock.connect(str(path))
        return True
    except OSError:
        return False


def _daemon_lock_held(sock_path):
    """True if a daemon holds the flock (starting or running)."""
    lock_path = daemon_sidecar_path(sock_path, "lock")
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _daemon_status_current(reply, tools=None):
    """True only for a status reply from this protocol version
    (and, when tools is given, with exactly that allowlist).
    An error dict, an old daemon with no version field, or a newer
    daemon all fail: sending them batch/list payloads they may not
    understand surfaces as a hard failure with no fallback (M3)."""
    if not (isinstance(reply, dict) and reply.get("ok") is True
            and reply.get("version") == DAEMON_PROTOCOL_VERSION
            and reply.get("daemon_protocol")
            == DAEMON_PROTOCOL_VERSION):
        return False
    return tools is None or reply.get("tools") == sorted(tools)


def ensure_daemon(wait_seconds=45, tools=None):
    """Start the daemon on demand if none is running; return True if up.

    A busy or still-starting daemon (lock held, or socket
    connectable) is waited on, never duplicated: only a daemon
    that is neither locked nor connectable gets spawned. A running
    daemon reporting a different protocol version or tool
    allowlist (upgrade, rollback, or an edited connector.json
    left it behind) is stopped and replaced; if it does
    not exit in time the caller falls back to a direct call rather
    than using it. Cold start: the daemon initializes (capped at
    20s per leg, 40s worst) before binding, inside the 45s wait;
    if that ever expires the caller goes direct while the daemon
    finishes starting -- duplicate sessions, never a replay (M6).
    Any spawn failure likewise falls back to direct.
    """
    import subprocess

    if DAEMON_SOCK is None:
        return False
    reply = daemon_request({"command": "status"}, timeout=3)
    if _daemon_status_current(reply, tools):
        return True
    deadline = time.time() + wait_seconds
    if isinstance(reply, dict) and reply.get("ok") is True:
        # Version/allowlist mismatch: stop the stale daemon (in-flight work
        # finishes gracefully, queued work is dropped unexecuted)
        # and spawn a current one once it has exited.
        daemon_request({"command": "stop"}, timeout=3)
        while time.time() < deadline:
            if (not _daemon_lock_held(DAEMON_SOCK)
                    and not _socket_connectable(DAEMON_SOCK)):
                break
            time.sleep(0.5)
        else:
            return False
    elif _daemon_lock_held(DAEMON_SOCK) or _socket_connectable(DAEMON_SOCK):
        while time.time() < deadline:
            reply = daemon_request({"command": "status"}, timeout=3)
            if _daemon_status_current(reply, tools):
                return True
            if isinstance(reply, dict) and reply.get("ok") is True:
                return False  # mismatched daemon busy; go direct
            time.sleep(0.5)
        return False
    log_path = daemon_sidecar_path(DAEMON_SOCK, "log")
    # Per-provider log, 0600. The daemon prints only pid/socket
    # readiness -- never headers, tokens, arguments or bodies.
    try:
        log_fd = os.open(log_path,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    except OSError:
        return False
    try:
        os.fchmod(log_fd, 0o600)
        subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "serve"],
            stdout=log_fd, stderr=log_fd, start_new_session=True)
    except OSError:
        return False
    finally:
        os.close(log_fd)
    while time.time() < deadline:
        if _daemon_status_current(
                daemon_request({"command": "status"}, timeout=3),
                tools):
            return True
        time.sleep(0.5)
    return False


def _daemon_handshake_ok(status, tools):
    return _daemon_status_current(status, tools)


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
            # route through ensure() anyway: the spawned
            # serve_daemon unlinks a stale socket under the
            # flock (inode-verified), and ensure_daemon refuses
            # to spawn a competitor while a daemon holds the
            # lock or the socket is connectable (busy daemon),
            # in which case the handshake check below fails.
            break
        sleep(0.1)
    else:
        return False
    if not ensure():
        return False
    return _daemon_handshake_ok(
        request({"command": "status"}, timeout=3), tools)


def daemon_execute(payload, tools, *, request=None,
                   ensure=None, sleep=None):
    """One work payload (single call, batch, or list-tools)
    through the daemon, restarting a stale daemon exactly once.
    Returns the daemon reply, or None when no usable daemon
    answers and the caller should go direct (nothing has been
    sent anywhere yet in that case).

    No-replay (M5): a lost reply raises from daemon_request and
    is never retried; the only retry is after a reply that
    proves non-execution (executed:false from a current daemon,
    or the legacy allowlist rejection string from a stale one).
    The payload carries the tools + daemon_protocol handshake
    fields so the daemon itself can reject a stale allowlist
    before executing anything.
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
    payload = {**payload, "tools": sorted(tools),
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
    # send the payload to the fresh daemon. A second rejection is
    # returned as-is; there is no retry loop.
    if not _restart_daemon(tools, request, ensure, sleep):
        return reply
    return request(payload)



def daemon_call(name, arguments, tools, *, request=None,
                ensure=None, sleep=None):
    """One tool call through the daemon (see daemon_execute)."""
    return daemon_execute(
        {"name": name, "arguments": arguments}, tools,
        request=request, ensure=ensure, sleep=sleep)


def _unlink_if_same_inode(path, identity):
    """Unlink path only if it is still the file we created."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    if (st.st_dev, st.st_ino) != identity:
        return False
    try:
        os.unlink(path)
        return True
    except OSError:
        return False


def _peer_gone(conn):
    """True if the daemon caller has disconnected (EOF/reset).

    A queued request whose caller is gone must not execute: the
    caller was told outcome-unknown (timeout/killed CLI) and may
    retry manually. Readable-with-data is not gone (extra bytes);
    readable-at-EOF is. Half-close also reads as EOF, hence the
    protocol rule that callers keep the socket open until reply.
    """
    try:
        readable, _, _ = select.select([conn], [], [], 0)
        if not readable:
            return False
        return conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
    except BlockingIOError:
        return False
    except (OSError, ValueError):
        return True


def serve_daemon(config, idle_seconds=4 * 3600, client_factory=None,
                 lanes=None):
    """Hold up to LANES MCP sessions; serve until idle or stop.
    Lane 0 initializes at startup; others on first use. MCP_LANES
    is read once here (clamped 1..8) unless `lanes` is given.

    Returns 0 without disturbing anything if another daemon already
    owns the lock or a connectable socket (pre-flock daemon).
    """
    lock_path = daemon_sidecar_path(DAEMON_SOCK, "lock")
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(lock_fd, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("daemon already running (lock held)", flush=True)
            return 0
        factory = client_factory or (lambda: Client(config))
        pool = LanePool(
            factory,
            lane_count_from_env() if lanes is None else lanes)
        # Cap each initialize leg at 20s (40s worst) so cold start
        # fits ensure_daemon's 45s wait instead of expiring into a
        # duplicate direct session (M6).
        pool.initialize_first(timeout=20)
        if DAEMON_SOCK.exists():
            if _socket_connectable(DAEMON_SOCK):
                # A live daemon without the flock (older build):
                # never unlink its socket.
                print("daemon already running (socket live)",
                      flush=True)
                pool.close_all()
                return 0
            st = os.stat(DAEMON_SOCK)
            if not _unlink_if_same_inode(
                    DAEMON_SOCK, (st.st_dev, st.st_ino)):
                print("daemon socket changed under us; not "
                      "unlinking", flush=True)
                pool.close_all()
                return 0
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # Bind under a 0077 umask so the socket is never briefly
        # group/world-accessible between bind and chmod.
        old_umask = os.umask(0o077)
        try:
            server.bind(str(DAEMON_SOCK))
        finally:
            os.umask(old_umask)
        os.chmod(DAEMON_SOCK, 0o600)
        server.listen(64)
        server.settimeout(1)
        st = os.stat(DAEMON_SOCK)
        sock_identity = (st.st_dev, st.st_ino)
        stopping = threading.Event()
        workers = set()
        workers_lock = threading.Lock()
        worker_slots = threading.BoundedSemaphore(DAEMON_MAX_WORKERS)
        conn_slots = threading.BoundedSemaphore(DAEMON_MAX_CONNECTIONS)
        # conn -> "reading" | "queued" | "executing" | "replying";
        # shutdown closes only reading conns (partial lines), drops
        # queued work unexecuted, and lets executing/replying finish
        # within their deadlines.
        conn_states = {}
        last_used = [time.time()]

        def keepalive():
            # Periodic ping keeps each lane's session warm. Visits
            # only idle, initialized lanes and never waits for one:
            # a busy lane's session is active anyway, and pinging
            # the last free lane would block a short call, so with
            # more than one lane the reserve lane is left alone
            # (its session re-initializes on 404 if it expires).
            # Every leg is timeout-capped (ping 10s, re-initialize
            # 10s per leg) so housekeeping holds a lane for at most
            # ~30s, not ~135s of a queued call's allowance (M5).
            while not stopping.wait(240):
                visited = ()
                while not stopping.is_set():
                    lane = pool.try_lease_extra(
                        exclude=visited,
                        leave_one_free=pool.size > 1,
                        ready_only=True)
                    if lane is None:
                        break
                    visited += (lane.index,)
                    try:
                        try:
                            lane.client.send("ping", {}, timeout=10)
                        except Exception:
                            try:
                                lane.client.session = None
                                lane.client.initialize(timeout=10)
                            except Exception:
                                pass
                    finally:
                        pool.release(lane)

        def set_state(conn, state):
            with workers_lock:
                conn_states[conn] = state

        def reply(conn, payload):
            # Overall send deadline, always called after
            # releasing the lane: a slow/non-reading caller must not block
            # the next call or pin this handler indefinitely (B1).
            set_state(conn, "replying")
            data = memoryview(json.dumps(payload).encode() + b"\n")
            deadline = time.monotonic() + DAEMON_REPLY_TIMEOUT
            try:
                while data:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return
                    conn.settimeout(remaining)
                    sent = conn.send(data)
                    if sent <= 0:
                        return
                    data = data[sent:]
            except OSError:
                pass  # caller gave up; daemon survives (R2)

        def handle(conn):
            with conn:
                # Read deadline (B2): a partial line held open by a
                # crashed caller expires instead of pinning a thread
                # and hanging stop forever.
                read_deadline = time.monotonic() + DAEMON_READ_TIMEOUT
                data = b""
                while b"\n" not in data:
                    if len(data) > DAEMON_MAX_REQUEST_BYTES:
                        reply(conn, {"error": "daemon request "
                                              "exceeded size cap"})
                        return
                    remaining = read_deadline - time.monotonic()
                    if remaining <= 0:
                        return
                    try:
                        conn.settimeout(remaining)
                        chunk = conn.recv(65536)
                    except OSError:
                        return  # caller went away / deadline / shutdown
                    if not chunk:
                        return
                    data += chunk
                if len(data) > DAEMON_MAX_REQUEST_BYTES:
                    reply(conn, {"error": "daemon request exceeded "
                                          "size cap"})
                    return
                try:
                    payload = json.loads(data.split(b"\n")[0])
                except ValueError:
                    reply(conn, {"error": "bad json"})
                    return
                if not isinstance(payload, dict):
                    reply(conn, {"error": "bad request"})
                    return
                command = payload.get("command")
                if command == "status":
                    # Status/stop do not extend idle life: polling
                    # must not keep an unused daemon alive forever.
                    reply(conn, {
                        "ok": True, "pid": os.getpid(),
                        "version": DAEMON_PROTOCOL_VERSION,
                        "daemon_protocol": DAEMON_PROTOCOL,
                        "tools": sorted(ALLOWED_TOOLS),
                        "keepalive": pool.any_keepalive(),
                        "session": pool.any_session(),
                        "lanes": pool.status()})
                    return
                if command == "stop":
                    reply(conn, {"ok": True, "stopping": True,
                                 "version": DAEMON_PROTOCOL_VERSION,
                                 "daemon_protocol": DAEMON_PROTOCOL})
                    stopping.set()
                    return
                if stopping.is_set():
                    reply(conn, {"error": "daemon stopping; "
                                          "not executed"})
                    return
                if payload.get("tools") is not None and (
                        payload["tools"] != sorted(ALLOWED_TOOLS)
                        or payload.get("daemon_protocol")
                        != DAEMON_PROTOCOL):
                    # Client and daemon disagree on the allowlist
                    # or protocol: this daemon is stale. Reject
                    # before leasing a lane, with executed:false
                    # proof so the client can restart it and retry
                    # without replay risk. Payloads without the
                    # handshake fields (raw/local callers) are
                    # still bound by ALLOWED_TOOLS in execute().
                    reply(conn, {
                        "error": "stale daemon: tool allowlist "
                                 "or protocol mismatch",
                        "error_code": "daemon_stale",
                        "executed": False})
                    return
                last_used[0] = time.time()
                if not worker_slots.acquire(blocking=False):
                    reply(conn, {"error": "daemon busy: too many "
                                          "queued requests; "
                                          "not executed"})
                    return
                try:
                    set_state(conn, "queued")
                    queued_since = time.monotonic()

                    def drop_reason():
                        # U1A drop rules, checked while queued for
                        # a lane and again after leasing: work that
                        # was abandoned, expired, or queued when the
                        # daemon stops is never executed (B1).
                        if stopping.is_set():
                            return "stopping"
                        if _peer_gone(conn):
                            return "abandoned"
                        if (time.monotonic() - queued_since
                                > DAEMON_QUEUE_ALLOWANCE):
                            return "expired"
                        return None

                    try:
                        lane = pool.lease(payload_lease_is_long(payload),
                                          check=drop_reason)
                    except LeaseAborted as aborted:
                        if aborted.reason == "stopping":
                            reply(conn, {"error": "daemon stopping; "
                                                  "not executed"})
                        elif aborted.reason == "expired":
                            reply(conn, {
                                "error": "daemon queue allowance "
                                         "expired; not executed"})
                        # abandoned: caller is gone, no reply.
                        return
                    except LaneUnavailable as error:
                        reply(conn, {"error": str(error)})
                        return
                    try:
                        # Recheck after leasing: stop/disconnect
                        # may have raced the lease.
                        reason = drop_reason()
                        if reason == "abandoned":
                            return
                        if reason == "stopping":
                            result = {"error": "daemon stopping; "
                                               "not executed"}
                        elif reason == "expired":
                            result = {
                                "error": "daemon queue allowance "
                                         "expired; not executed"}
                        else:
                            set_state(conn, "executing")
                            result = execute(payload, conn, lane)
                    finally:
                        pool.release(lane)
                    # Reply after releasing the lane (B1): a slow
                    # reader must not block the next call on it.
                    reply(conn, result)
                finally:
                    worker_slots.release()

        def execute(payload, conn, lane):
            """One tool/batch/list request on its leased lane."""
            command = payload.get("command")
            try:
                if command == "batch":
                    calls = validate_calls(payload.get("calls"))
                    fail_fast = payload.get("fail_fast", False)
                    if not isinstance(fail_fast, bool):
                        return {"error": "fail_fast must be a boolean"}

                    def should_continue():
                        return (not stopping.is_set()
                                and not _peer_gone(conn))

                    if batch_is_parallel(calls, fail_fast):
                        results, any_error = run_parallel_reads(
                            pool, lane, calls,
                            should_continue=should_continue)
                    else:
                        # Any call outside PARALLEL_SAFE_TOOLS (or
                        # fail_fast): in order, on this one lane.
                        results, any_error = run_batch(
                            lane.client, calls, fail_fast=fail_fast,
                            should_continue=should_continue)
                    return {"results": results,
                            "any_error": any_error}
                if command == "list-tools":
                    cursor = payload.get("cursor")
                    if cursor is not None and not isinstance(
                            cursor, str):
                        return {"error": "cursor must be a string"}
                    return {"result": lane.client.list_tools(cursor)}
                name = payload.get("name")
                if name not in ALLOWED_TOOLS:
                    return {"error": f"{name!r} is not in "
                                     "ALLOWED_TOOLS",
                            "error_code": "tool_not_allowed",
                            "executed": False}
                arguments = payload.get("arguments", {})
                if not isinstance(arguments, dict):
                    return {"error": "arguments must be a JSON object"}
                return {"result": lane.client.call_tool(name,
                                                       arguments)}
            except Exception as error:
                return {"error": str(error)}

        keepalive_thread = threading.Thread(target=keepalive,
                                            daemon=True)
        keepalive_thread.start()
        print(f"daemon ready pid={os.getpid()} sock={DAEMON_SOCK}",
              flush=True)
        try:
            while not stopping.is_set():
                if time.time() - last_used[0] >= idle_seconds:
                    break
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                # Recheck stopping after accept (B2): a connection
                # accepted in the window after stop must not execute.
                if stopping.is_set():
                    conn.close()
                    break
                # Thread bound at accept (B2): partial-line
                # connections count too; excess is closed at once
                # rather than spawning unbounded threads.
                if not conn_slots.acquire(blocking=False):
                    conn.close()
                    continue
                def run(conn=conn):
                    try:
                        handle(conn)
                    finally:
                        with workers_lock:
                            workers.discard(threading.current_thread())
                            conn_states.pop(conn, None)
                        conn_slots.release()
                worker = threading.Thread(target=run, daemon=True)
                with workers_lock:
                    workers.add(worker)
                    conn_states[conn] = "reading"
                worker.start()
        finally:
            stopping.set()
            server.close()
            # Expire stuck readers (partial lines) so shutdown
            # cannot hang on them (B2); queued handlers drop their
            # work unexecuted on seeing stopping, executing work
            # finishes and replies within its deadlines.
            with workers_lock:
                reading = [c for c, s in conn_states.items()
                           if s == "reading"]
            for conn in reading:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
            while True:
                with workers_lock:
                    alive = [w for w in workers if w.is_alive()]
                if not alive:
                    break
                for worker in alive:
                    worker.join(timeout=1)
            # Keepalive wakes on stopping; give a mid-ping visit a
            # bounded chance to release its lane, then close lanes
            # in parallel inside one deadline (not 15s per lane),
            # so shutdown stays inside ensure_daemon's 45s wait.
            keepalive_thread.join(timeout=5)
            try:
                pool.close_all(timeout=15)
            finally:
                _unlink_if_same_inode(DAEMON_SOCK, sock_identity)
        return 0
    finally:
        os.close(lock_fd)  # releases the flock



# Idle span the probe must prove reuse across; production eviction
# (POOL_IDLE_EVICT_SECONDS=20) stays strictly under it, so a pooled
# socket is never reused after an unproven idle gap (M1).
PROBE_IDLE_SECONDS = 21


def probe_keepalive(config, idle_seconds=PROBE_IDLE_SECONDS):
    """Strict pooled-path probe for the Muse VM :3130 proxy.

    Runs initialize + ping + tools/list + a read-only tools/call,
    then sleeps idle_seconds and pings again, all over one pooled
    connection with no urllib fallback: immediate sequential reuse
    alone does not prove the proxy keeps idle pooled sockets (M1).
    Prints a JSON verdict (statuses and reuse only -- never
    headers, tokens or session ids). Exit 0 only if keep-alive was
    honored on every request including the delayed leg; that is
    the gate for enabling MCP_KEEPALIVE=1 live.
    """
    client = Client(config, keepalive=True, strict_pool=True)
    error = None
    safe_tool = next(
        (name for name in ("device_info", "host_overview")
         if name in config["tools"]), None)
    try:
        if safe_tool is None:
            raise McpError(
                "no read-only tool in allowlist to probe tools/call")
        client.initialize()
        client.send("ping", {})
        client.list_tools()
        client.call_tool(safe_tool, {})
        if idle_seconds > 0:
            time.sleep(idle_seconds)
            # Bypass client-side eviction for this leg only: the
            # point is whether the PROXY kept the idle socket.
            # Production evicts at POOL_IDLE_EVICT_SECONDS, under
            # the span proven here.
            client._pool_last_used = time.monotonic()
        client.send("ping", {})
    except McpError as exc:
        error = str(exc)
    requests = list(client.pool_stats)
    client.close()
    honored = (
        error is None and len(requests) >= 6
        and all(not r["will_close"] for r in requests)
        and all(r["reused"] for r in requests[1:])
        and len({r["connection"] for r in requests}) == 1)
    verdict = (
        "keep-alive honored incl. delayed idle reuse; to enable: "
        "run daemon-stop, then make the next call with "
        "MCP_KEEPALIVE=1 in its environment so the fresh daemon "
        "inherits it (a running daemon ignores later env changes); "
        "to disable: daemon-stop, then call without MCP_KEEPALIVE"
        if honored else
        "do not enable MCP_KEEPALIVE; keep the urllib path")
    print(json.dumps({
        "ok": honored, "keepalive_honored": honored,
        "idle_seconds_proven": idle_seconds if honored else 0,
        "pool_idle_evict_seconds": POOL_IDLE_EVICT_SECONDS,
        "requests": requests, "error": error, "verdict": verdict,
    }, ensure_ascii=False))
    return 0 if honored else 1


# GET /mcp sends ": ok" immediately from the server, so whether it
# arrives promptly measures proxy buffering on :3130 with no server
# change. Pass within 2s; give up after 10s.
PROBE_STREAM_PASS_SECONDS = 2
PROBE_STREAM_GIVE_UP_SECONDS = 10


def probe_stream(config, pass_seconds=PROBE_STREAM_PASS_SECONDS,
                 give_up_seconds=PROBE_STREAM_GIVE_UP_SECONDS,
                 client_factory=None):
    """Time the first line of GET /mcp (the ": ok" comment).

    Prints JSON with timings only -- never headers, tokens or
    session ids. Exit 0 only if ": ok" arrives within
    pass_seconds; a buffering proxy delays it past the pass line
    (or to the give-up deadline) and fails."""
    client = (client_factory() if client_factory
              else Client(config, keepalive=False))
    started = time.monotonic()
    initialize_ms = None
    first_line_ms = None
    first_line_ok = False
    status = None
    error = None
    try:
        client.initialize()
        initialize_ms = round((time.monotonic() - started) * 1000, 1)
        headers = {
            "Accept": "text/event-stream",
            "MCP-Protocol-Version": client.protocol,
        }
        if client.session:
            headers["Mcp-Session-Id"] = client.session
        request = urllib.request.Request(
            client.endpoint, headers=headers, method="GET")
        # getattr: probe test stubs may not carry the seam.
        getattr(client, "_add_surrogate", _add_surrogate)(
            request, client.provider, client.host)
        get_started = time.monotonic()
        try:
            with client.opener.open(
                    request, timeout=give_up_seconds) as response:
                status = response.status
                line = response.readline()
                first_line_ms = round(
                    (time.monotonic() - get_started) * 1000, 1)
                first_line_ok = line.strip() == b": ok"
        except urllib.error.HTTPError as exc:
            status = exc.code
            first_line_ms = round(
                (time.monotonic() - get_started) * 1000, 1)
            error = "http_error"
        except Exception as exc:
            first_line_ms = round(
                (time.monotonic() - get_started) * 1000, 1)
            error = type(exc).__name__
    except Exception as exc:
        error = type(exc).__name__
    finally:
        try:
            client.close()
        except Exception:
            pass
    ok = (error is None and first_line_ok
          and first_line_ms is not None
          and first_line_ms <= pass_seconds * 1000)
    print(json.dumps({
        "ok": ok,
        "stream_unbuffered": ok,
        "initialize_ms": initialize_ms,
        "first_line_ms": first_line_ms,
        "first_line_is_ok": first_line_ok,
        "pass_within_ms": pass_seconds * 1000,
        "give_up_ms": give_up_seconds * 1000,
        "status": status,
        "error": error,
        "verdict": ("GET /mcp first line arrived promptly; the "
                    "proxy does not buffer the event stream"
                    if ok else
                    "first line delayed or missing; the proxy "
                    "buffers the event stream (or GET /mcp is "
                    "unavailable)"),
    }, ensure_ascii=False))
    return 0 if ok else 1


def _percentile(values, pct):
    """Nearest-rank percentile of a nonempty list."""
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * pct // 100))
    return ordered[min(rank, len(ordered)) - 1]


def probe_latency(config, calls=10, client_factory=None, lanes=None):
    """Measure call latency and parallel-read benefit.

    p50/p95 for `calls` sequential device_info calls on one lane,
    then wall time for the same eight read calls run in order on
    that lane and in parallel across lanes (the daemon batch path:
    leased lane plus extra lanes, reserve lane left free, lanes
    warmed before the parallel leg). Prints JSON timings only."""
    if calls < 1:
        raise McpError("probe-latency --calls must be at least 1")
    for tool in ("device_info", "read"):
        if tool not in config["tools"]:
            print(json.dumps({
                "ok": False, "error": f"{tool} not in allowlist"}))
            return 1
    factory = client_factory or (lambda: Client(config))
    pool = LanePool(
        factory, lane_count_from_env() if lanes is None else lanes)
    error = None
    device_ms = []
    read_sequential_ms = None
    read_parallel_ms = None
    parallel_workers = None
    try:
        pool.initialize_first(timeout=20)
        lane = pool.lease(False)
        try:
            for _ in range(calls):
                started = time.monotonic()
                result = lane.client.call_tool("device_info", {})
                device_ms.append(
                    (time.monotonic() - started) * 1000)
                if result.get("isError"):
                    raise McpError("device_info returned isError")
            read_calls = [{"name": "read",
                           "arguments": {"paths": ["."],
                                         "max_bytes": 1024}}
                          for _ in range(8)]
            started = time.monotonic()
            results, any_error = run_batch(lane.client, read_calls)
            read_sequential_ms = round(
                (time.monotonic() - started) * 1000, 1)
            if any_error:
                raise McpError("sequential read batch failed")
            # Warm extra lanes before timing so the parallel leg
            # measures steady-state lanes, not initialize.
            warmed = []
            while len(warmed) + 1 < min(8, pool.size, BATCH_LANES):
                extra = pool.try_lease_extra()
                if extra is None:
                    break
                warmed.append(extra)
            parallel_workers = 1 + len(warmed)
            for extra in warmed:
                pool.release(extra)
            started = time.monotonic()
            results, any_error = run_parallel_reads(
                pool, lane, read_calls)
            read_parallel_ms = round(
                (time.monotonic() - started) * 1000, 1)
            if any_error or len(results) != 8:
                raise McpError("parallel read batch failed")
        finally:
            pool.release(lane)
    except Exception as exc:
        error = type(exc).__name__
    finally:
        pool.close_all()
    ok = error is None
    print(json.dumps({
        "ok": ok,
        "calls": calls,
        "device_info_p50_ms": (round(_percentile(device_ms, 50), 1)
                               if device_ms else None),
        "device_info_p95_ms": (round(_percentile(device_ms, 95), 1)
                               if device_ms else None),
        "read_calls": 8,
        "read_sequential_wall_ms": read_sequential_ms,
        "read_parallel_wall_ms": read_parallel_ms,
        "parallel_workers": parallel_workers,
        "lanes": pool.size,
        "speedup": (round(read_sequential_ms / read_parallel_ms, 2)
                    if ok and read_parallel_ms else None),
        "error": error,
    }, ensure_ascii=False))
    return 0 if ok else 1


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
    subparsers.add_parser(
        "probe-keepalive",
        help="strict pooled-connection probe; exit 0 only if "
             "keep-alive is honored end to end")
    subparsers.add_parser(
        "probe-stream",
        help="time the first line of GET /mcp; exit 0 only if "
             "': ok' arrives within 2s (proxy does not buffer)")
    latency = subparsers.add_parser(
        "probe-latency",
        help="p50/p95 sequential device_info plus sequential vs "
             "parallel wall time for eight read calls")
    latency.add_argument("--calls", type=int, default=10,
                         help="sequential device_info calls "
                              "(default 10)")
    batching = subparsers.add_parser("batch")
    batching.add_argument("--fail-fast", action="store_true",
                          help="stop after the first error entry; "
                               "later calls are not sent")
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
    if args.command == "probe-keepalive":
        return probe_keepalive(config)
    if args.command == "probe-stream":
        return probe_stream(config)
    if args.command == "probe-latency":
        if args.calls < 1:
            parser.error("--calls must be at least 1")
        return probe_latency(config, calls=args.calls)
    if args.command == "daemon-status":
        print(json.dumps(daemon_request({"command": "status"}, timeout=5)
                         or {"ok": False, "running": False}))
        return 0
    if args.command == "daemon-stop":
        print(json.dumps(daemon_request({"command": "stop"}, timeout=5)
                         or {"ok": False, "running": False}))
        return 0
    # call-tool, batch and list-tools all route through the warm
    # daemon, leasing one lane each (concurrent calls may overlap;
    # order between separate calls is not guaranteed -- use one
    # batch when order matters). Direct connection is the fallback
    # only when the daemon was unreachable before anything was sent.
    if args.command == "call-tool":
        if getattr(args, "ack", False) and ACK_SUPPORTED:
            # Server-side slim ack; stripped server-side. Only enable
            # once the deployed server accepts "_ack" (strict schemas
            # reject unknown fields on older builds).
            arguments = {**arguments, "_ack": True}
        payload = {"name": args.name, "arguments": arguments}
    elif args.command == "batch":
        payload = {"command": "batch", "calls": calls,
                   "fail_fast": bool(args.fail_fast)}
    else:
        payload = {"command": "list-tools", "cursor": args.cursor}
    if not os.environ.get("MCP_NO_DAEMON"):
        # Handshake-checked daemon payload (call, batch and
        # list-tools alike); a stale daemon is restarted before
        # sending, or after a not-executed rejection, never by
        # replaying a sent payload (M2/M5).
        reply = daemon_execute(payload, config["tools"])
        if reply is not None:
            if "error" in reply:
                print("error: "
                      + _sanitize_text(reply["error"], 512),
                      file=sys.stderr)
                return 1
            if args.command == "batch":
                results = reply["results"]
                for entry in results:
                    if "result" in entry:
                        entry["result"] = present_result(
                            entry["result"])
                print(json.dumps(results, ensure_ascii=False))
                return 1 if reply.get("any_error") else 0
            shown = present_result(reply["result"])
            out = (slim_ack(shown)
                   if getattr(args, "ack", False) else shown)
            print(json.dumps(out, ensure_ascii=False))
            return 1 if reply["result"].get("isError") else 0
    client = Client(config)
    try:
        client.initialize()
        if args.command == "list-tools":
            result = client.list_tools(args.cursor)
        elif args.command == "batch":
            results, any_error = run_batch(
                client, calls, fail_fast=bool(args.fail_fast))
            for entry in results:
                if "result" in entry:
                    entry["result"] = present_result(entry["result"])
            print(json.dumps(results, ensure_ascii=False))
            return 1 if any_error else 0
        else:
            # call_tool, not send: direct path gets the same 404
            # session-expired re-init replay as daemon/batch paths.
            result = client.call_tool(args.name, arguments)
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
