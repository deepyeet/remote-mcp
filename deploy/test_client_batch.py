#!/usr/bin/env python3
"""Offline tests for client.py batch validation/isolation. No network."""

import importlib.util
import json
import pathlib
import tempfile

spec = importlib.util.spec_from_file_location(
    "client", pathlib.Path(__file__).with_name("client.py"))
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


def write_calls(payload):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(payload, f)
    f.close()
    return f.name


def expect_value_error(payload, label):
    try:
        client.load_calls(write_calls(payload))
    except ValueError:
        return
    raise AssertionError(f"{label}: expected ValueError")


def main():
    calls = client.load_calls(write_calls([
        {"name": "device_info"},
        {"name": "unit_status", "arguments": {"name": "x.service"}},
    ]))
    assert calls == [
        {"name": "device_info", "arguments": {}},
        {"name": "unit_status", "arguments": {"name": "x.service"}},
    ], calls
    expect_value_error([], "empty")
    expect_value_error({"name": "device_info"}, "not a list")
    expect_value_error([{"name": "rm_rf"}], "not allowlisted")
    expect_value_error([{"name": "device_info", "arguments": []}], "bad arguments")
    expect_value_error([{"name": "device_info", "extra": 1}], "extra key")
    expect_value_error([{"name": "device_info"}] * 65, "over cap")
    for tool in ("host_overview", "unit_status", "unit_logs",
                 "docker_ps", "docker_logs", "docker_stats",
                 "lsp_status", "lsp_diagnostics", "lsp_navigate", "lsp_rename"):
        assert tool in client.ALLOWED_TOOLS, tool
    with open(pathlib.Path(__file__).resolve().parent / "connector.example.json") as fh:
        example_tools = set(json.load(fh)["tools"])
    assert client.ALL_TOOLS == example_tools, (
        len(client.ALL_TOOLS), len(example_tools))

    class StubClient:
        def send(self, method, params):
            name = params["name"]
            if name == "host_overview":
                raise client.McpError("boom")
            if name == "docker_ps":
                return {"isError": True, "content": []}
            return {"content": [{"type": "text", "text": "{}"}]}

    results, any_error = client.run_batch(StubClient(), [
        {"name": "device_info", "arguments": {}},
        {"name": "host_overview", "arguments": {}},
        {"name": "docker_ps", "arguments": {}},
        {"name": "device_info", "arguments": {}},
    ])
    assert any_error
    assert len(results) == 4
    assert "result" in results[0] and results[1]["error"] == "boom"
    assert results[2]["result"]["isError"] and "result" in results[3]
    # R2: connector.json validation
    import os
    def write_config(doc):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(doc, f); f.close(); return f.name
    good = {"provider": "custom.vm_muse",
            "endpoint": "https://vm-muse.tail1d4696.ts.net/mcp",
            "tools": ["device_info", "exec_command"]}
    cfg = client.load_connector_config(write_config(good))
    assert cfg["tools"] == {"device_info", "exec_command"}
    assert cfg["host"] == "vm-muse.tail1d4696.ts.net"
    for bad in [
            {**good, "extra": 1},
            {**good, "provider": "vm_muse"},
            {**good, "endpoint": "http://vm-muse.tail1d4696.ts.net/mcp"},
            {**good, "endpoint": "https://evil.example.com/mcp"},
            {**good, "endpoint": "https://vm-muse.tail1d4696.ts.net/other"},
            {**good, "tools": []},
            {**good, "tools": ["rm_rf"]},
            {**good, "tools": ["device_info", "device_info"]},
    ]:
        try:
            client.load_connector_config(write_config(bad))
        except client.McpError:
            pass
        else:
            raise AssertionError(f"bad config accepted: {bad}")
    try:
        client.load_connector_config("/nonexistent/connector.json")
    except client.McpError:
        pass
    else:
        raise AssertionError("missing config accepted")

    # R2: image content saved to /tmp 0600, no base64 out;
    # duplicate structured text dropped, differing text kept.
    import base64 as b64
    png = b"\x89PNG-fake"
    result = {"content": [
        {"type": "image", "data": b64.b64encode(png).decode(),
         "mimeType": "image/png"},
        {"type": "text", "text": json.dumps({"ok": True})},
        {"type": "text", "text": "different"}],
        "structuredContent": {"ok": True}}
    shown = client.present_result(result)
    assert b64.b64encode(png).decode() not in json.dumps(shown)
    img = shown["content"][0]
    assert img["type"] == "image" and img["bytes"] == len(png)
    assert open(img["path"], "rb").read() == png
    assert oct(os.stat(img["path"]).st_mode & 0o777) == "0o600"
    os.unlink(img["path"])
    texts = [c["text"] for c in shown["content"] if c["type"] == "text"]
    assert texts == ["different"], texts
    print("batch client tests pass")


if __name__ == "__main__":
    main()
