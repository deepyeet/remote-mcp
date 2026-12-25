# Document worker image + supervisor (U2.1a)

Repo-side half of plan v2.1 `U2.1`. U2.1b (Ansible `play-01` host
prereqs: rootless Docker on juju-vm, then build/deploy/verify) consumes
exactly these artifacts; nothing here publishes an image publicly or
deploys anything by itself.

## Pieces

- `Dockerfile` — pinned base `python:3.12-slim-bookworm@sha256:632b…`
  (Python 3.12.16, amd64+arm64 index), uv by digest, exact-pinned
  `pyproject.toml` + hash-locked `uv.lock` (`uv sync --frozen`),
  Tesseract/traineddata `.deb`s SHA-256-verified against
  `models/MANIFEST.sha256` before install, other apt packages at exact
  bookworm versions, `INCLUDE_GHOSTSCRIPT=0|1` build arg (default 0;
  Ghostscript is the red-tier private-local exception, opt-in only).
  RapidOCR's bundled ONNX models are hash-checked against the manifest
  then stripped: the read-only models mount is the only model source.
  Final build step runs `verify_image_contents.py` (license hashes +
  NOTICE, zero standalone dict/font files, no veraPDF/JVM/DocQuadNet/
  UVDoc/GC-Net, traineddata copyright gate, manifest binding).
  Image `USER` is non-root `docworker` (10001) for rootful test runs.
- `worker/supervisor.py` — UDS proto-v1 server: hello/health/
  capabilities, C-A1 bundled JSON Schema 2020-12 args gate (refuses to
  start without jsonschema/schemas), hard light/heavy slot caps with
  fail-fast `queue_full` (the host owns queueing/fairness in
  `internal/worker/pool.go`; the supervisor never queues), connection
  thread cap + total frame-read deadline, TTL-cached hello capability
  probe, 60 s pre-cancelled map, `accepted` only after child spawn,
  15 s heartbeat, ≤2 Hz progress, per-request child in its own
  session with `killpg` cancel/deadline enforcement against silent
  children (select/poll, capped child lines), secrets via anonymous
  `os.pipe()` FD only with a bounded full write (zero `.pw` files,
  frame secrets dropped on dispatch), fresh staging/tmp per job,
  RLIMITs, per-op thread env.
  Children recycle at every job boundary by construction (stronger
  than the plan's 20/100-job recycle; revisit warm residency only if
  U2.0b latency measurements demand it).
- `worker/registry.py` + `worker/ops/__init__.py` — op discovery via
  literal `OP_SPEC` parsing (no supervisor imports of op modules);
  U2.2+ add one module each. No ops ship in U2.1a: unimplemented tools
  fail closed with `missing_dependency`. Capability probe verifies
  model hashes, the traineddata gate, and dict/font exclusion, and
  advertises engines/models honestly in `hello_ack`.
- `models/fetch_models.py` + `models/sources.json` — hash-to-file
  binding: every manifest filename has exactly one pinned source
  (copied from U2.0a ledger `pinned_urls`); downloads land via `.part`
  + hash check + atomic rename, mismatches delete the partial and fail.
  `--verify-only` is the offline check; downloads are size-capped,
  total-timeout-bounded, and redirect-allowlist-checked per hop.
  `--bundle/--verify-bundle` make/check a deterministic tar.gz
  (gzip mtime pinned, `bundle.json` included-set manifest; verify
  rejects incomplete/duplicate/symlink/extra members and any
  sources/manifest binding break) for offline transfer. veraPDF is
  `host-only` kind and is fetched only with explicit
  `--include host-only` to a host directory, never into the image.
- `run_worker.py` — host launcher and runtime-flag enforcement point
  (Ansible's systemd --user unit ExecStarts this): refuses non-rootless
  Docker (except `--allow-rootful-test`, which forces the non-root
  user), image by digest only, `--network=none --read-only
  --cap-drop=ALL --security-opt=no-new-privileges:true --user=0:0`
  (rootless maps to the host user), pids/memory/cpu caps, 128 MiB
  noexec tmpfs `/tmp`, artifacts+models bind mounts read-only,
  worker-sock/jobs/cache read-write, no Docker socket mount. Mount
  paths containing commas are rejected (mount-option injection), the
  socket dir is forced to `0700`, and `--check <container>` asserts
  the exact inspect shape (mount set/sources/RW, caps, security
  opts, limits, tmpfs, user, image digest, env), not mere presence.
  `--print-argv` supports Ansible/tests.

## Build / fetch (host, U2.1b)

```sh
# Models into the docstore (read-only mount source), verified:
python3 deploy/doc-worker/models/fetch_models.py \
  --dest ~/.local/share/remote-mcp/docstore/models --include model

# Private local image build from repo root (rootless Docker):
docker buildx build -f deploy/doc-worker/Dockerfile \
  --build-arg INCLUDE_GHOSTSCRIPT=0 \
  -t remote-mcp-doc-worker:u21a .
docker image inspect remote-mcp-doc-worker:u21a --format '{{.Id}}'
# Run by digest through the enforcing launcher:
python3 deploy/doc-worker/run_worker.py \
  --image remote-mcp-doc-worker@sha256:<image-id-hex>
```

## Verified in U2.1a / owed by U2.1b

Verified without a Docker daemon (muse is denied the rootful socket
and rootless Docker is not installed yet; no sudo used): supervisor/
registry/fetch/launcher/image-gate unit tests with fake ops, live
fetch+hash verification of all model/wheel/amd64-deb artifacts against
the U2.0a manifest, traineddata copyright hash inside the pinned
`.deb` equals the ledger pin, `uv lock`/`uv sync --frozen` resolution
with the RapidOCR wheel hash matching the manifest, Dockerfile static
pin tests.

Deferred to U2.1b (recorded, not cleared here): ledger entry
clearance (`tesseract-traineddata`/`debian-bookworm-slim-base`/
`cpython` stay `required_before_use=true` until built-image
evidence), SBOM generation from the built image, and the apt
snapshot/inventory capture from the actual build. U2.1a-fix does not
touch `ledger.json`.

Owed by U2.1b: Ansible play-01 rootless Docker prereqs
(`docker-ce-rootless-extras`, `uidmap`, `slirp4netns`, subuid/subgid,
cgroup delegation, linger; `--check --diff` first per owner gate G-2),
actual image build (amd64; arm64 via buildx for Pi later), container
smoke (offline egress, RO mounts, UID mapping, hello/health through
the socket, `run_worker.py --check`), then clearing
`tesseract-traineddata`/`debian-bookworm-slim-base`/`cpython` ledger
entries only on that built-image evidence. Live VM rollout remains
U2.7, not U2.1b.
