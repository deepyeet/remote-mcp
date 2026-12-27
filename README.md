# remote-mcp

An MCP server that exposes host tools (command execution, file
read/write/search, patching, process control) for a single OS account.
It serves over HTTPS as a Tailscale node using tsnet, with bearer-token
authentication and a caller allowlist. An optional document-processing
tool set can be enabled in config; it talks to a separate worker
process over a Unix socket.

Forked from [soren-labs/rmc](https://github.com/soren-labs/hostmcp).

## Build

Requires Go (see `go.mod` for the version).

```sh
go vet ./...
go test ./...
CGO_ENABLED=0 go build -o remote-mcp ./cmd/remote-mcp
```

## Run

Generate a token, then create a config file:

```sh
./remote-mcp gen-token
mkdir -p ~/.config/remote-mcp
cp deploy/config.example.json ~/.config/remote-mcp/config.json
chmod 600 ~/.config/remote-mcp/config.json
```

Edit the config: set `token_sha256` to the hash printed by
`gen-token`, set `allowed_callers` to the client identities permitted
to connect (for example `node:client.example.ts.net`), and set
`audit_log` to a writable path. All other fields are optional.

The document tool set needs only `document_pack.deployment_profile`
(`vm-doc` or `pi-doc`; `off` disables it) and
`document_pack.principal_access` (per-principal `off`/`read`/`full`
rules). Paths, size caps, TTLs, job slots, queues, timeouts,
artifact visibility and feature flags default from the profile in
code; any of them may still be set explicitly in `document_pack`
to override the default, and an existing full config keeps working
unchanged. Default paths: input root `~/doc-inbox`, docstore
`~/.local/share/remote-mcp/docstore`, worker socket under the user
runtime directory (`/run/user/<uid>/remote-mcp/worker-sock/`);
defaulted directories are created with mode 0700, while explicitly
configured paths must already exist. Feature flags
(`allow_hardlinks`, `allow_ghostscript_fallback`, `enable_*`)
default off, and setting one true fails startup until the worker
capability it gates is negotiated. Export stays disabled unless
`export_roots` is set.

Start the server with a hostname and tags for its Tailscale node:

```sh
TS_AUTHKEY=<one-time-auth-key> ./remote-mcp \
  --hostname remote-mcp --tags tag:remote-mcp
```

The auth key is only needed on first start; node state persists under
`~/.local/state/remote-mcp/`. A systemd user unit example is in
`deploy/remote-mcp.service`. For local testing,
`./remote-mcp --listen 127.0.0.1:8080` serves on loopback instead.

Note: an authenticated caller can run commands and access files with
the full authority of the account running the server. Run it as a
dedicated, unprivileged account and restrict network access to it.

## License

MIT. See [LICENSE](LICENSE). Third-party components used by the
optional document worker are listed in `docs/license-ledger.md`.
