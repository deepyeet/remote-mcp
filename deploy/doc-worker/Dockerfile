# remote-mcp document worker image (U2.1a, plan v2.1).
#
# Private local-only build: never publish this image to a public
# registry (AGPL/GPL components; see docs/license-ledger.md). Build
# from the repository root so worker/, schemas/ and deploy/doc-worker/
# are in context:
#   docker buildx build -f deploy/doc-worker/Dockerfile \
#     --build-arg INCLUDE_GHOSTSCRIPT=0 -t remote-mcp-doc-worker:u21a .
# Runtime hardening (--network=none, --read-only, --cap-drop=ALL,
# no-new-privileges, rootless --user 0:0, RO artifacts/models mounts)
# is enforced host-side by deploy/doc-worker/run_worker.py.
#
# Supply-chain pins: base image by index digest (python 3.12.16,
# Debian bookworm, amd64+arm64), uv by digest, Python deps exact-pinned
# in pyproject.toml and hash-locked in uv.lock (uv sync --frozen),
# Tesseract/traineddata .debs downloaded and SHA-256 verified against
# models/MANIFEST.sha256 before install, other apt packages pinned to
# exact bookworm versions. Models are NOT baked in: the verified
# read-only models mount is the only model source, and the RapidOCR
# wheel's bundled ONNX files are hash-checked then stripped below.

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ARG TARGETARCH
ARG INCLUDE_GHOSTSCRIPT=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_NO_CACHE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/remote-mcp/.venv \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    PATH=/opt/remote-mcp/.venv/bin:/usr/local/bin:/usr/bin:/bin

COPY --from=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /usr/local/bin/uv

# Worker code, schemas, and doc-worker metadata first so the deb fetch
# below can verify against the baked manifest.
COPY worker/ /opt/remote-mcp/worker/
COPY schemas/v1/bundled/ /opt/remote-mcp/schemas/v1/bundled/
COPY deploy/doc-worker/pyproject.toml deploy/doc-worker/uv.lock \
     deploy/doc-worker/ledger.json deploy/doc-worker/gen_notice.py \
     deploy/doc-worker/verify_image_contents.py \
     /opt/remote-mcp/deploy/doc-worker/
COPY deploy/doc-worker/licenses/ /opt/remote-mcp/deploy/doc-worker/licenses/
COPY deploy/doc-worker/models/MANIFEST.sha256 \
     deploy/doc-worker/models/sources.json \
     deploy/doc-worker/models/fetch_models.py \
     /opt/remote-mcp/deploy/doc-worker/models/

# Native packages: exact bookworm versions. unpaper is omitted:
# Debian unpaper depends on libavcodec59, which pulls GPL
# libx264/libx265 encoders (no-x265 rule, U2.1b SBOM audit). Tesseract + traineddata
# come from manifest-verified .debs (hash-to-file binding), not apt
# resolution, so the traineddata copyright gate has a pinned input.
RUN set -eux; \
    apt-get update; \
    python3 /opt/remote-mcp/deploy/doc-worker/models/fetch_models.py \
        --dest /tmp/debs --include deb --arch "${TARGETARCH}"; \
    if [ "${INCLUDE_GHOSTSCRIPT}" = "1" ]; then \
        GS_PKG="ghostscript=10.0.0~dfsg-11+deb12u9"; \
    elif [ "${INCLUDE_GHOSTSCRIPT}" = "0" ]; then \
        GS_PKG=""; \
    else \
        echo "INCLUDE_GHOSTSCRIPT must be 0 or 1" >&2; exit 1; \
    fi; \
    apt-get install -y --no-install-recommends \
        /tmp/debs/*.deb \
        "poppler-utils=22.12.0-2+deb12u3" \
        "qpdf=11.3.0-1+deb12u1" \
        "libglib2.0-0=2.74.6-2+deb12u9" \
        "libgomp1=12.2.0-14+deb12u1" \
        "pngquant=2.17.0-1" \
        "libimage-exiftool-perl=12.57+dfsg-1" \
        ${GS_PKG}; \
    mkdir -p /usr/share/fonts/opentype/noto; \
    python3 /opt/remote-mcp/deploy/doc-worker/models/fetch_models.py \
        --dest /usr/share/fonts/opentype/noto --include font --arch "${TARGETARCH}"; \
    rm -rf /tmp/debs /var/lib/apt/lists/*

# Python dependencies: frozen hash-locked sync, then strip the
# RapidOCR wheel's bundled models after verifying each one is exactly
# a manifest-pinned artifact (an unexpected bundled model fails the
# build instead of silently shipping).
RUN set -eux; \
    cd /opt/remote-mcp/deploy/doc-worker; \
    uv sync --frozen --no-dev --python /usr/local/bin/python3.12; \
    python3 - <<'PYEOF'
import hashlib
from pathlib import Path

manifest = {}
for line in Path(
    "/opt/remote-mcp/deploy/doc-worker/models/MANIFEST.sha256"
).read_text().splitlines():
    if "  " in line:
        digest, name = line.split("  ", 1)
        manifest[name.strip()] = digest
models_dir = Path(
    "/opt/remote-mcp/.venv/lib/python3.12/site-packages/rapidocr/models"
)
for onnx in sorted(models_dir.glob("*.onnx")):
    digest = hashlib.sha256(onnx.read_bytes()).hexdigest()
    if manifest.get(onnx.name) != digest:
        raise SystemExit(f"bundled rapidocr model not manifest-pinned: {onnx.name}")
    onnx.unlink()
    print(f"stripped bundled model {onnx.name} (served from models mount)")
PYEOF

# NOTICE from the ledger, dpkg inventory for SBOM audit, non-root user
# for rootful test runs (rootless production maps --user 0:0 to host).
RUN set -eux; \
    mkdir -p /usr/share/doc/remote-mcp-doc-worker /docstore /run/worker-sock; \
    python3 /opt/remote-mcp/deploy/doc-worker/gen_notice.py --print-notice \
        > /usr/share/doc/remote-mcp-doc-worker/NOTICE; \
    dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' \
        > /usr/share/doc/remote-mcp-doc-worker/packages.txt; \
    /usr/sbin/groupadd --gid 10001 docworker; \
    /usr/sbin/useradd --uid 10001 --gid 10001 --no-create-home \
        --shell /usr/sbin/nologin docworker; \
    chown -R docworker:docworker /run/worker-sock

# Mechanical Decision F / traineddata / license gate: build fails here
# if dict/font files, veraPDF, deferred/rejected artifacts, unverified
# licenses, or a traineddata hash mismatch would ship.
RUN python3 /opt/remote-mcp/deploy/doc-worker/verify_image_contents.py \
        --root / --expect-ghostscript "${INCLUDE_GHOSTSCRIPT}"

USER docworker
WORKDIR /opt/remote-mcp
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD ["python3", "/opt/remote-mcp/worker/supervisor.py", "--healthcheck"]
ENTRYPOINT ["python3", "/opt/remote-mcp/worker/supervisor.py"]
