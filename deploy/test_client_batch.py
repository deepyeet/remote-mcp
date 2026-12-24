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
                 "docker_ps", "docker_logs", "docker_stats"):
        assert tool in client.ALLOWED_TOOLS, tool
    assert len(client.ALLOWED_TOOLS) == 24, len(client.ALLOWED_TOOLS)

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
    print("batch client tests pass")


if __name__ == "__main__":
    main()
