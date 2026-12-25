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
import fcntl
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


ACK_SUPPORTED = True  # server deployed 2026-12-18
# Every tool remote-mcp can serve; an instance's connector.json
# tools list (the allowlist) must be a subset.
ALL_TOOLS: set[str] = {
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
ALLOWED_TOOLS = ALL_TOOLS  # replaced by config tools in main()
PROTOCOLS = {"2025-11-25", "2025-06-18", "2025-03-26"}
TAILNET_SUFFIX = ".tail1d4696.ts.net"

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
    "http_probe": 45,       # 30s timeout_ms cap + 15, floor 45
}
# Daemon layer: a caller may queue behind one in-flight long call
# (execution is serialized on the session), so its wait budget is the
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
DAEMON_PROTOCOL_VERSION = 2
# Methods safe to retry on a fresh connection after a transport
# failure that may have delivered the request. tools/call is never
# in this set: a mutating call that may have run is outcome-unknown.
SAFE_RETRY_METHODS = frozenset({"ping", "initialize", "tools/list"})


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


class Client:
    """One MCP session. Not thread-safe by itself: the daemon
    serializes every call on its lock (status/stop bypass it), and
    direct use is single-threaded. Keep-alive pooling is opt-in
    (MCP_KEEPALIVE=1) until the :3130 probe passes on the Muse VM;
    the urllib path remains the default and the fallback."""

    def __init__(self, config=None, keepalive=None, strict_pool=False):
        self.config = config or load_connector_config()
        self.endpoint = self.config["endpoint"]
        self.provider = self.config["provider"]
        self.host = self.config["host"]
        proxy = os.environ["HTTPS_PROXY"].rsplit(":", 1)[0] + ":3130"
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({"https": proxy}))
        parsed_proxy = urllib.parse.urlsplit(proxy)
        self.proxy_host = parsed_proxy.hostname
        self.proxy_port = parsed_proxy.port or 3130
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

    def _new_pool_conn(self, timeout):
        if self._pool_conn_factory is not None:
            conn = self._pool_conn_factory()
        else:
            conn = http.client.HTTPSConnection(
                self.proxy_host, self.proxy_port,
                timeout=min(timeout, POOL_CONNECT_TIMEOUT),
                context=ssl.create_default_context())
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

    def _acquire_pool_conn(self, timeout):
        conn = self._pool_conn
        if conn is not None:
            idle = time.monotonic() - self._pool_last_used
            if idle > POOL_IDLE_EVICT_SECONDS or self._peer_closed(conn):
                self._close_pool()
                conn = None
        if conn is not None:
            return conn, True
        conn = self._new_pool_conn(timeout)
        self._pool_conn = conn
        return conn, False

    def _send_pooled(self, method, encoded, headers, request_id,
                     notification, timeout):
        # Overall monotonic deadline for request+response: the tool
        # timeout is a budget, not a per-recv idle allowance that a
        # trickling stream could extend indefinitely (M2).
        deadline = time.monotonic() + timeout
        conn, reused = self._acquire_pool_conn(timeout)
        if getattr(conn, "sock", None) is not None:
            try:
                conn.sock.settimeout(timeout)
            except OSError:
                pass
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
        _add_surrogate(request, self.provider, self.host)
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
        # cannot hold the session lock / cold start for ~135s (M5/M6).
        if timeout is None:
            timeout = method_timeout(method, params)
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
        if self._pool_available():
            try:
                pooled = self._surrogate_headers(headers, encoded)
                return self._send_pooled(
                    method, encoded, pooled, request_id,
                    notification, timeout)
            except _PreSendError:
                self._pool_disabled = True
                self._close_pool()
                if self.strict_pool:
                    raise McpError(
                        "keep-alive probe: pooled connection failed "
                        "before send; do not enable MCP_KEEPALIVE") from None
                # Nothing reached the origin: fall through to urllib.
            except _AfterSendError:
                self._pool_disabled = True
                self._close_pool()
                if self.strict_pool or method not in SAFE_RETRY_METHODS:
                    raise McpError(
                        "MCP request did not complete; check any "
                        "write before retrying") from None
                if method == "initialize":
                    self.session = None
                # Safe method: retry once on the urllib path below
                # with a fresh request id.
                self.sequence += 1
                request_id = self.sequence
                body["id"] = request_id
                encoded = json.dumps(body).encode()
                if self.session:
                    headers["Mcp-Session-Id"] = self.session
                else:
                    headers.pop("Mcp-Session-Id", None)
        request = urllib.request.Request(self.endpoint, data=encoded, headers=headers, method="POST")
        _add_surrogate(request, self.provider, self.host)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                if method == "initialize" and 200 <= response.status < 300:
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
            raise McpError(f"MCP returned HTTP {error.code}; the operation was not replayed",
                           http_status=error.code) from None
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

    @staticmethod
    def _arm_deadline(conn, deadline):
        """Set the pooled socket timeout to the time left until the
        overall deadline; raise McpError once it has passed. The
        per-recv timeout alone would let a trickling stream extend
        a call past its budget indefinitely."""
        if deadline is None:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise McpError(
                "MCP request exceeded its overall deadline; "
                "check any write before retrying")
        sock = getattr(conn, "sock", None) if conn is not None else None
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
        content_type = response.headers.get_content_type()
        if content_type == "application/json":
            cls._arm_deadline(conn, deadline)
            result = cls.decode(response.read(), request_id)
            cls._arm_deadline(conn, deadline)
            if result is None:
                raise McpError("MCP returned the wrong request ID")
            return result, True
        if content_type != "text/event-stream":
            raise McpError("MCP returned an unsupported content type")
        data = []
        while True:
            cls._arm_deadline(conn, deadline)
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
    def read_result(cls, response, request_id):
        result, _consumed = cls._read_result(response, request_id)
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

    def close(self):
        session, self.session = self.session, None
        if session and self._pool_conn is not None:
            conn = self._pool_conn
            try:
                headers = {"MCP-Protocol-Version": self.protocol,
                           "Mcp-Session-Id": session}
                request = urllib.request.Request(
                    self.endpoint, method="DELETE", headers=headers)
                _add_surrogate(request, self.provider, self.host)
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
        _add_surrogate(request, self.provider, self.host)
        try:
            with self.opener.open(request, timeout=15):
                pass
        except Exception:
            pass

    def initialize(self, timeout=None):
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


def slim_ack(result):
    """Compact acknowledgement: scalars only, no nested state dumps.

    Mutation tools often return full state (30KB+); for interactive work
    the caller usually needs ok/error plus a few scalar fields. Full
    result remains available without --ack.
    """
    # server ack passthrough: already slim, do not double-wrap
    sc0 = result.get("structuredContent")
    if isinstance(sc0, dict) and sc0.get("ack") is True:
        return {"ok": not result.get("isError"), **sc0}
    if isinstance(sc0, dict) and "fields" in sc0 and "nestedKeys" in sc0 and "bytes" in sc0:
        return {"ok": not result.get("isError"), **sc0}
    ack = {"ok": not result.get("isError"), "bytes": len(json.dumps(result))}
    sc = result.get("structuredContent")
    if isinstance(sc, dict):
        ack["fields"] = {k: v for k, v in sc.items()
                         if isinstance(v, (str, int, float, bool)) or v is None}
        ack["nestedKeys"] = [k for k, v in sc.items()
                             if isinstance(v, (dict, list))]
    texts = [c.get("text", "") for c in result.get("content", [])
             if isinstance(c, dict) and c.get("type") == "text"]
    if texts and texts != ["tool completed"]:
        ack["text"] = texts[0][:500]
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
    out = []
    for item in content:
        if not isinstance(item, dict):
            out.append(item); continue
        if item.get("type") == "image" and isinstance(
                item.get("data"), str):
            mime = item.get("mimeType", "image/png")
            data = base64.b64decode(item["data"])
            path = Path("/tmp") / (
                f"remote-mcp-{secrets.token_hex(8)}"
                f"{_IMAGE_EXT.get(mime, '.img')}")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            out.append({"type": "image", "path": str(path),
                        "mimeType": mime, "bytes": len(data)})
            continue
        if item.get("type") == "text" and structured is not None:
            try:
                if json.loads(item.get("text", "")) == structured:
                    continue
            except ValueError:
                pass
        out.append(item)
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
    """Run calls sequentially on one session -- never in parallel
    (parallel read-only batching waits for the session/concurrency
    adjudication). A failed call becomes an error entry; without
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
        try:
            if hasattr(client, "call_tool"):
                result = client.call_tool(call["name"],
                                          call["arguments"])
            else:
                result = client.send("tools/call", {
                    "name": call["name"],
                    "arguments": call["arguments"]})
            entry = {"name": call["name"], "result": result}
            failed = bool(result.get("isError"))
        except Exception as error:  # per-call isolation
            entry = {"name": call["name"], "error": str(error)}
            failed = True
        results.append(entry)
        any_error = any_error or failed
        if failed and fail_fast:
            break
    return results, any_error


# --- persistent daemon -------------------------------------------------
# One long-lived process holds the MCP session so interactive calls skip
# initialize/close (~6s on a slow path). CLI talks to it over a Unix
# socket in the workspace; if no daemon answers, calls go direct.
# Dispatch is threaded: status/stop never wait behind an in-flight
# call, while tool execution stays serialized on one lock (one
# session, one request at a time -- no parallel batching yet).
# Singleton correctness: an flock lockfile held for the daemon's
# lifetime plus inode-verified socket cleanup, so a second daemon
# can neither steal nor unlink the live socket.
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
            sock.sendall(json.dumps(payload).encode() + b"\n")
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


def _daemon_status_current(reply):
    """True only for a status reply from this protocol version.
    An error dict, an old daemon with no version field, or a newer
    daemon all fail: sending them batch/list payloads they may not
    understand surfaces as a hard failure with no fallback (M3)."""
    return (isinstance(reply, dict) and reply.get("ok") is True
            and reply.get("version") == DAEMON_PROTOCOL_VERSION)


def ensure_daemon(wait_seconds=45):
    """Start the daemon on demand if none is running; return True if up.

    A busy or still-starting daemon (lock held, or socket
    connectable) is waited on, never duplicated: only a daemon
    that is neither locked nor connectable gets spawned. A running
    daemon reporting a different protocol version (upgrade or
    rollback left it behind) is stopped and replaced; if it does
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
    if _daemon_status_current(reply):
        return True
    deadline = time.time() + wait_seconds
    if isinstance(reply, dict) and reply.get("ok") is True:
        # Version mismatch: stop the stale daemon (in-flight work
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
            if _daemon_status_current(reply):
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
                daemon_request({"command": "status"}, timeout=3)):
            return True
        time.sleep(0.5)
    return False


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


def serve_daemon(config, idle_seconds=4 * 3600, client_factory=None):
    """Hold one MCP session; serve calls until idle timeout or stop.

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
        client = client_factory() if client_factory else Client(config)
        # Cap each initialize leg at 20s (40s worst) so cold start
        # fits ensure_daemon's 45s wait instead of expiring into a
        # duplicate direct session (M6).
        client.initialize(timeout=20)
        if DAEMON_SOCK.exists():
            if _socket_connectable(DAEMON_SOCK):
                # A live daemon without the flock (older build):
                # never unlink its socket.
                print("daemon already running (socket live)",
                      flush=True)
                client.close()
                return 0
            st = os.stat(DAEMON_SOCK)
            if not _unlink_if_same_inode(
                    DAEMON_SOCK, (st.st_dev, st.st_ino)):
                print("daemon socket changed under us; not "
                      "unlinking", flush=True)
                client.close()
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
        lock = threading.Lock()          # serializes session use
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
            # Periodic ping keeps the session warm. Skipped while a
            # call is in flight (the session is active anyway), so
            # it never queues ahead of or races a real call. Every
            # leg is timeout-capped (ping 10s, re-initialize 10s per
            # leg) so housekeeping can hold the session lock for at
            # most ~30s, not ~135s of a queued call's allowance (M5).
            while not stopping.wait(240):
                if not lock.acquire(blocking=False):
                    continue
                try:
                    if stopping.is_set():
                        return
                    try:
                        client.send("ping", {}, timeout=10)
                    except Exception:
                        try:
                            client.session = None
                            client.initialize(timeout=10)
                        except Exception:
                            pass
                finally:
                    lock.release()

        def set_state(conn, state):
            with workers_lock:
                conn_states[conn] = state

        def reply(conn, payload):
            # Overall send deadline, always called WITHOUT the
            # session lock: a slow/non-reading caller must not block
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
                        "keepalive": bool(getattr(
                            client, "keepalive_enabled", False)),
                        "session": bool(client.session)})
                    return
                if command == "stop":
                    reply(conn, {"ok": True, "stopping": True,
                                 "version": DAEMON_PROTOCOL_VERSION})
                    stopping.set()
                    return
                last_used[0] = time.time()
                if stopping.is_set():
                    reply(conn, {"error": "daemon stopping; "
                                          "not executed"})
                    return
                if not worker_slots.acquire(blocking=False):
                    reply(conn, {"error": "daemon busy: too many "
                                          "queued requests; "
                                          "not executed"})
                    return
                try:
                    set_state(conn, "queued")
                    queued_since = time.monotonic()
                    # Wait for the session without ever starting
                    # stale work (B1): drop, unexecuted, if the
                    # daemon stops, the caller disconnects, or the
                    # queue allowance (the caller's wait budget
                    # beyond its own tool timeout) expires. Poll
                    # the lock so each condition is rechecked.
                    while not lock.acquire(timeout=0.1):
                        if stopping.is_set():
                            reply(conn, {"error": "daemon stopping; "
                                                  "not executed"})
                            return
                        if _peer_gone(conn):
                            return  # abandoned; never execute
                        if (time.monotonic() - queued_since
                                > DAEMON_QUEUE_ALLOWANCE):
                            reply(conn, {
                                "error": "daemon queue allowance "
                                         "expired; not executed"})
                            return
                    try:
                        # Recheck under the lock: stop/disconnect
                        # may have raced the acquire.
                        if stopping.is_set():
                            result = {"error": "daemon stopping; "
                                               "not executed"}
                        elif _peer_gone(conn):
                            return
                        elif (time.monotonic() - queued_since
                                > DAEMON_QUEUE_ALLOWANCE):
                            result = {
                                "error": "daemon queue allowance "
                                         "expired; not executed"}
                        else:
                            set_state(conn, "executing")
                            result = execute(payload, conn)
                    finally:
                        lock.release()
                    # Reply outside the session lock (B1).
                    reply(conn, result)
                finally:
                    worker_slots.release()

        def execute(payload, conn):
            """One tool/batch/list request; caller holds the lock."""
            command = payload.get("command")
            try:
                if command == "batch":
                    calls = validate_calls(payload.get("calls"))
                    fail_fast = payload.get("fail_fast", False)
                    if not isinstance(fail_fast, bool):
                        return {"error": "fail_fast must be a boolean"}
                    results, any_error = run_batch(
                        client, calls, fail_fast=fail_fast,
                        should_continue=lambda: (
                            not stopping.is_set()
                            and not _peer_gone(conn)))
                    return {"results": results,
                            "any_error": any_error}
                if command == "list-tools":
                    cursor = payload.get("cursor")
                    if cursor is not None and not isinstance(
                            cursor, str):
                        return {"error": "cursor must be a string"}
                    return {"result": client.list_tools(cursor)}
                name = payload.get("name")
                if name not in ALLOWED_TOOLS:
                    return {"error": f"{name!r} is not in "
                                     "ALLOWED_TOOLS"}
                arguments = payload.get("arguments", {})
                if not isinstance(arguments, dict):
                    return {"error": "arguments must be a JSON object"}
                return {"result": client.call_tool(name, arguments)}
            except Exception as error:
                return {"error": str(error)}

        threading.Thread(target=keepalive, daemon=True).start()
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
            with lock:
                try:
                    client.close()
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    listing = subparsers.add_parser("list-tools")
    listing.add_argument("--cursor")
    calling = subparsers.add_parser("call-tool")
    calling.add_argument("--name", required=True)
    calling.add_argument("--ack", action="store_true", help="print slim acknowledgement instead of full result")
    arg_src = calling.add_mutually_exclusive_group(required=True)
    arg_src.add_argument("--arguments-file", type=Path)
    arg_src.add_argument("--arguments-stdin", action="store_true")
    subparsers.add_parser("serve")
    subparsers.add_parser("daemon-status")
    subparsers.add_parser("daemon-stop")
    subparsers.add_parser(
        "probe-keepalive",
        help="strict pooled-connection probe; exit 0 only if "
             "keep-alive is honored end to end")
    batching = subparsers.add_parser("batch")
    batching.add_argument("--fail-fast", action="store_true",
                          help="stop after the first error entry; "
                               "later calls are not sent")
    calls_src = batching.add_mutually_exclusive_group(required=True)
    calls_src.add_argument("--calls-file", type=Path)
    calls_src.add_argument("--calls-stdin", action="store_true")
    args = parser.parse_args()
    config = load_connector_config()
    global ALLOWED_TOOLS, DAEMON_SOCK
    ALLOWED_TOOLS = config["tools"]
    DAEMON_SOCK = daemon_sock_path(config)
    arguments = None
    calls = None
    if args.command == "call-tool":
        if args.name not in ALLOWED_TOOLS:
            parser.error("Inspect this operation's schema and add its exact name to ALLOWED_TOOLS")
        raw = sys.stdin.buffer.read() if args.arguments_stdin else args.arguments_file.read_bytes()
        arguments = json.loads(raw)
        if not isinstance(arguments, dict):
            parser.error("arguments must be a JSON object")
    elif args.command == "batch":
        try:
            calls = load_calls("-" if args.calls_stdin else args.calls_file)
        except ValueError as error:
            parser.error(str(error))
    if args.command == "serve":
        return serve_daemon(config)
    if args.command == "probe-keepalive":
        return probe_keepalive(config)
    if args.command == "daemon-status":
        print(json.dumps(daemon_request({"command": "status"}, timeout=5)
                         or {"ok": False, "running": False}))
        return 0
    if args.command == "daemon-stop":
        print(json.dumps(daemon_request({"command": "stop"}, timeout=5)
                         or {"ok": False, "running": False}))
        return 0
    # call-tool, batch and list-tools all route through the warm
    # daemon sequentially; direct connection is the fallback only
    # when the daemon was unreachable before anything was sent.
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
        ensure_daemon()
        reply = daemon_request(payload)
        if reply is not None:
            if "error" in reply:
                print(f"error: {reply['error']}", file=sys.stderr)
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
