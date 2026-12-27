#!/usr/bin/env bash
# U4.1: build the linux/arm64 doc-worker image on vm-host (x86_64,
# rootless Docker, no sudo, no host binfmt) and emit a SHA-256 tarball
# for private transfer to the Pi. Never publishes; never builds on Pi.
#
# Mechanism (proven 2026-12-27): a docker-container buildx builder
# (moby/buildkit pinned by digest) whose container gets qemu-aarch64
# (tonistiigi/binfmt pinned by digest) copied in and registered in its
# OWN binfmt_misc mount with flags POCF. P (preserve argv0) is load-
# bearing: without it qemu shifts argv and dash `sh -c 'set -eux; ...'`
# treats the script as a filename. Host binfmt_misc is untouched;
# `docker buildx rm u41arm` fully reverses the setup.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
COMMIT="$(git rev-parse --short HEAD)"
TAG="${1:-remote-mcp-doc-worker:doc-${COMMIT}-arm64}"
OUT="${2:-/tmp/remote-mcp-doc-worker-${COMMIT}-arm64.tar}"
BUILDKIT="moby/buildkit@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
BINFMT="tonistiigi/binfmt@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0"
BUILDER="u41arm"
if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  docker buildx create --name "$BUILDER" --driver docker-container \
    --driver-opt "image=${BUILDKIT}" --bootstrap
fi
CID="buildx_buildkit_${BUILDER}0"
if ! docker exec "$CID" test -e /proc/sys/fs/binfmt_misc/qemu-aarch64 2>/dev/null; then
  TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
  docker create --name u41-binfmt-extract "$BINFMT" >/dev/null
  docker cp u41-binfmt-extract:/usr/bin/qemu-aarch64 "$TMPD/qemu-aarch64"
  docker rm u41-binfmt-extract >/dev/null
  docker cp "$TMPD/qemu-aarch64" "$CID:/usr/bin/qemu-aarch64"
  docker exec --privileged "$CID" sh -c '
    mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null || true
    echo ":qemu-aarch64:M::\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-aarch64:POCF" \
      > /proc/sys/fs/binfmt_misc/register'
fi
nice -n 10 docker buildx build --builder "$BUILDER" --platform linux/arm64 \
  --load --build-arg INCLUDE_GHOSTSCRIPT=0 \
  -f deploy/doc-worker/Dockerfile -t "$TAG" .
ARCH="$(docker image inspect "$TAG" --format '{{.Architecture}}')"
[ "$ARCH" = "arm64" ] || { echo "arch=$ARCH, want arm64" >&2; exit 1; }
docker image inspect "$TAG" --format 'image={{.Id}} size={{.Size}}'
docker save "$TAG" -o "$OUT"
sha256sum "$OUT" | tee "${OUT}.sha256"
echo "tarball=$OUT tag=$TAG"
