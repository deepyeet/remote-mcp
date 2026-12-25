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
import json
import os
from pathlib import Path
import secrets
import sys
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


class McpError(RuntimeError):
    """A transport or protocol failure with no automatic replay."""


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


class Client:
    def __init__(self, config=None):
        self.config = config or load_connector_config()
        self.endpoint = self.config["endpoint"]
        self.provider = self.config["provider"]
        self.host = self.config["host"]
        proxy = os.environ["HTTPS_PROXY"].rsplit(":", 1)[0] + ":3130"
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({"https": proxy}))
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
        _add_surrogate(request, self.provider, self.host)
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

    def close(self):
        if not self.session:
            return
        request = urllib.request.Request(self.endpoint, method="DELETE", headers={
            "MCP-Protocol-Version": self.protocol,
            "Mcp-Session-Id": self.session,
        })
        _add_surrogate(request, self.provider, self.host)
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


def daemon_request(payload, timeout=120):
    """Send one JSON line to the daemon; return parsed reply or None."""
    import socket

    if not DAEMON_SOCK.exists():
        return None
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(DAEMON_SOCK))
            sock.sendall(json.dumps(payload).encode() + b"\n")
            sent = True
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



def ensure_daemon(wait_seconds=30):
    """Start the daemon on demand if none is running; return True if up."""
    import subprocess
    import time

    if daemon_request({"command": "status"}, timeout=3):
        return True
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
                         "session": bool(client.session)}).encode() + b"\n")
                    continue
                name = payload.get("name")
                if name not in ALLOWED_TOOLS:
                    conn.sendall(json.dumps(
                        {"error": f"{name!r} is not in ALLOWED_TOOLS"}).encode() + b"\n")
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
    batching = subparsers.add_parser("batch")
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
        if not os.environ.get("MCP_NO_DAEMON"):
            ensure_daemon()
        reply = daemon_request({"name": args.name, "arguments": arguments})
        if reply is not None:
            if "error" in reply:
                print(f"error: {reply['error']}", file=sys.stderr)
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
