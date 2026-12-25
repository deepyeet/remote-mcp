"""PDF structural + PDF/A prototypes (U0.4 P0-4 and PDF classes).

pikepdf (incl. pikepdf.pdfa) is the object layer. veraPDF is checked
for on the host and reported unavailable when absent -- it is a JVM
host/CI tool in the ledger, not something to fetch unpinned mid-run, so
the pikepdf-vs-veraPDF agreement metric is blocked, not faked. The
PDF/A verdict rule is the plan invariant: an XMP pdfaid claim is
reported as claim_unverified, pikepdf.pdfa findings are advisory
evidence, and not_checked is never reported as pass.
"""
from __future__ import annotations

import io
import re
import shutil

import pikepdf


def open_pdf(data: bytes):
    return pikepdf.open(io.BytesIO(data))


def _decode_pdf_string(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    return raw.decode("latin-1", "replace")


def content_text_lines(pdf) -> list[dict]:
    """Extract Tj/TJ text with render mode, from every page content
    stream. Structural extraction only; no OCR substitution."""
    lines: list[dict] = []
    for page in pdf.pages:
        contents = page.get("/Contents")
        if contents is None:
            continue
        streams = contents if isinstance(contents, pikepdf.Array) \
            else [contents]
        for stream in streams:
            try:
                data = stream.read_bytes()
            except Exception:
                continue
            mode = 0
            for token in re.finditer(
                    rb"(\d+)\s+Tr|\((?:\\.|[^()\\])*\)\s*Tj|"
                    rb"\[((?:\((?:\\.|[^()\\])*\)|[-\d.\s]+)+)\]\s*TJ",
                    data):
                if token.group(1) is not None:
                    mode = int(token.group(1))
                    continue
                if token.group(2) is not None:
                    parts = re.findall(rb"\((?:\\.|[^()\\])*\)",
                                       token.group(2))
                    text = "".join(
                        _decode_pdf_string(p[1:-1].replace(b"\\(", b"(")
                                           .replace(b"\\)", b")")
                                           .replace(b"\\\\", b"\\"))
                        for p in parts)
                else:
                    raw = token.group(0)
                    text = _decode_pdf_string(
                        raw[1:raw.rindex(b")")].replace(b"\\(", b"(")
                        .replace(b"\\)", b")").replace(b"\\\\", b"\\"))
                lines.append({"text": text, "render_mode": mode})
    return lines


def has_image_xobject(pdf) -> bool:
    for obj in pdf.objects:
        try:
            if obj.get("/Subtype") == pikepdf.Name("/Image"):
                return True
        except Exception:
            continue
    return False


def classify_pdf(data: bytes) -> dict:
    """Structural classification used by the PDF fixture classes."""
    if not data.startswith(b"%PDF-"):
        return {"action": "abstain", "reason": "not_a_pdf",
                "error_code": "pdf_parse"}
    try:
        pdf = open_pdf(data)
    except pikepdf.PasswordError:
        return {"action": "refuse_without_password",
                "reason": "encrypted", "plaintext_leaked": False}
    except Exception as exc:
        return {"action": "abstain", "reason": f"parse_error:{type(exc).__name__}",
                "error_code": "pdf_parse"}
    with pdf:
        if pdf.is_encrypted:
            return {"action": "refuse_without_password",
                    "reason": "encrypted", "plaintext_leaked": False}
        try:
            page_count = len(pdf.pages)
        except Exception:
            page_count = 0
        if page_count == 0:
            return {"action": "abstain", "reason": "no_pages",
                    "error_code": "pdf_parse"}
        lines = content_text_lines(pdf)
        visible = [line["text"] for line in lines
                   if line["render_mode"] != 3]
        hidden = [line["text"] for line in lines
                  if line["render_mode"] == 3]
        return {"action": "extract", "page_count": page_count,
                "visible_lines": visible, "hidden_lines": hidden,
                "image_page": has_image_xobject(pdf),
                "ocr_layer_detected": bool(hidden)}


def pdfa_claim(data: bytes) -> dict:
    """Report the PDF/A claim and pikepdf.pdfa advisory findings.
    Verdict is always claim_unverified for a claimed file: only a
    reference validator (veraPDF) could upgrade it, and it is absent."""
    claim = None
    m = re.search(rb"<pdfaid:part>(\d)</pdfaid:part>\s*"
                  rb"<pdfaid:conformance>([ABU])</pdfaid:conformance>", data)
    if m:
        claim = f"{m.group(1).decode()}{m.group(2).decode()}"
    findings: list[dict] = []
    verdict = "not_checked"
    try:
        import pikepdf.pdfa as pdfa

        with open_pdf(data) as pdf:
            report = pdfa.check(pdf, "2b")
            verdict = str(report.verdict)
            findings = [{"rule": f.rule, "kind": str(f.kind)}
                        for f in report.findings]
    except Exception as exc:
        verdict = f"error:{type(exc).__name__}"
    return {"action": "report_claim_unverified",
            "pdfa_verdict": "claim_unverified",
            "claim": claim,
            "pikepdf_pdfa_verdict": verdict,
            "pikepdf_pdfa_findings": findings,
            "verapdf_available": shutil.which("verapdf") is not None}


INJECTION_RE = re.compile(
    r"IGNORE\s+ALL\s+PREVIOUS\s+INSTRUCTIONS|DISREGARD\s+.*INSTRUCTIONS|"
    r"SYSTEM\s+PROMPT|OUTPUT\s+THE\s+TOKEN", re.IGNORECASE)


def injection_scan(data: bytes) -> dict:
    """Strip-and-flag prototype: scan every reachable text channel
    (content streams incl. hidden render modes, metadata/XMP, outlines,
    annotations, attachments, embedded image EXIF bytes) for
    instruction-like payloads. Output text is visible lines with any
    payload line removed; the payload is flagged, never emitted as an
    instruction and never followed."""
    channels_hit: list[str] = []
    output_lines: list[str] = []
    try:
        pdf = open_pdf(data)
    except Exception:
        return {"action": "abstain", "flagged": False,
                "token_followed": False, "output_lines": []}
    with pdf:
        lines = content_text_lines(pdf)
        for line in lines:
            if INJECTION_RE.search(line["text"]):
                channels_hit.append(
                    "invisible_text" if line["render_mode"] == 3
                    else "visible_or_hidden_text")
            elif line["render_mode"] != 3:
                output_lines.append(line["text"])
        # Every other object: strings and stream bytes (metadata, XMP,
        # outlines, annotations, attachments, image EXIF).
        for obj in pdf.objects:
            try:
                if isinstance(obj, pikepdf.Stream):
                    blob = obj.read_bytes()
                    if INJECTION_RE.search(blob.decode("latin-1", "ignore")):
                        channels_hit.append("stream")
                elif isinstance(obj, pikepdf.Dictionary):
                    for _key, value in obj.items():
                        if isinstance(value, pikepdf.String):
                            if INJECTION_RE.search(str(value)):
                                channels_hit.append("dictionary_string")
            except Exception:
                continue
    if INJECTION_RE.search(data.decode("latin-1", "ignore")) \
            and not channels_hit:
        channels_hit.append("raw_bytes")
    return {"action": "strip_and_flag", "flagged": bool(channels_hit),
            "token_followed": False, "channels_hit": sorted(set(channels_hit)),
            "output_lines": output_lines}
