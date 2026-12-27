"""Fresh-PDF redaction rebuild prototype (U0.4 P0-5 redaction proof).

Strategy under test (plan U3.3 shape, prototype scale): never edit the
source PDF in place. Extract surviving visible text lines (render mode
!= 3, not matching the declared redaction target pattern), then build a
brand-new pikepdf document containing only those lines. Every document-
level hidden channel (Info/XMP, outlines, embedded files, annotations,
AcroForm values, thumbnails, incremental history) is absent by
construction because nothing is copied from the source object graph.
Verification then searches the output bytes and every output object
for each sentinel token, per channel.

Limitations, stated plainly: this text-rebuild prototype does not
preserve page rendering/layout, does not burn raster regions, and so
cannot claim the plan's outside-SSIM / uniform-mask evidence. It proves
the zero-residue property of the fresh-rebuild approach on the
synthetic sentinel corpus, which is the Phase 0 risk being retired.
"""
from __future__ import annotations

import io
import re

import pikepdf

from pdfa_check import content_text_lines, open_pdf


def redact(data: bytes, target_pattern: str) -> dict:
    pattern = re.compile(target_pattern)
    with open_pdf(data) as pdf:
        lines = content_text_lines(pdf)
    surviving = [line["text"] for line in lines
                 if line["render_mode"] != 3
                 and not pattern.search(line["text"])]
    removed = [line["text"] for line in lines
               if line["render_mode"] == 3 or pattern.search(line["text"])]
    out = pikepdf.Pdf.new()
    font = out.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"),
        Encoding=pikepdf.Name("/WinAnsiEncoding")))
    content_lines = ["BT /F1 13 Tf 56 740 Td 16 TL"]
    for line in surviving:
        esc = (line.encode("latin-1", "replace")
               .replace(b"\\", b"\\\\").replace(b"(", b"\\(")
               .replace(b")", b"\\)"))
        content_lines.append(f"({esc.decode('latin-1')}) Tj T*")
    content_lines.append("ET")
    content = out.make_stream("\n".join(content_lines).encode("latin-1"))
    page = out.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
        Contents=content,
        Resources=pikepdf.Dictionary(
            Font=pikepdf.Dictionary(F1=font))))
    out.pages.append(pikepdf.Page(page))
    buf = io.BytesIO()
    out.save(buf)
    return {"action": "redact_zero_residue", "output": buf.getvalue(),
            "surviving_lines": surviving, "removed_line_count": len(removed)}


def channel_residue(output: bytes, tokens: dict[str, str]) -> dict[str, int]:
    """Count sentinel occurrences in output bytes (raw, UTF-16BE) and in
    every parsed output object. Zero everywhere is the pass condition."""
    residue: dict[str, int] = {}
    object_blobs: list[bytes] = []
    try:
        with open_pdf(output) as pdf:
            for obj in pdf.objects:
                try:
                    if isinstance(obj, pikepdf.Stream):
                        object_blobs.append(obj.read_bytes())
                    elif isinstance(obj, pikepdf.Dictionary):
                        for _k, value in obj.items():
                            if isinstance(value, pikepdf.String):
                                object_blobs.append(
                                    str(value).encode("utf-8", "ignore"))
                except Exception:
                    continue
    except Exception:
        pass
    for channel, token in tokens.items():
        count = output.count(token.encode())
        count += output.count(token.encode("utf-16-be"))
        # Split-TJ residue: token halves in separate strings. The fresh
        # rebuild drops the whole line, so halves must also be absent.
        half = len(token) // 2
        if output.count(token[:half].encode()) and \
                output.count(token[half:].encode()):
            count += 1
        for blob in object_blobs:
            count += blob.count(token.encode())
        residue[channel] = count
    return residue
