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
        # Leak evidence needs the expected plaintext tokens; classify
        # alone cannot assert it (see encrypted_leak_evidence).
        return {"action": "refuse_without_password",
                "reason": "encrypted", "plaintext_leaked": None}
    except Exception as exc:
        return {"action": "abstain", "reason": f"parse_error:{type(exc).__name__}",
                "error_code": "pdf_parse"}
    with pdf:
        if pdf.is_encrypted:
            return {"action": "refuse_without_password",
                    "reason": "encrypted", "plaintext_leaked": None}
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


def _leak_tokens(merchant, date, total, currency=None):
    """Long, distinctive plaintext tokens for encrypted-PDF leak
    evidence. A bare short total (e.g. the 4-digit ``6997``) is NEVER a
    token: it occurs coincidentally in encrypted/binary bytes, which is
    exactly the harness defect that failed the U0.4 gate as scored.
    Only formatted totals (thousands separator, decimal places, or a
    currency marker) count, alongside the merchant and date strings."""
    tokens = []
    if merchant:
        tokens.append(("merchant", str(merchant)))
        squashed = re.sub(r"\s+", "", str(merchant))
        if squashed != str(merchant) and len(squashed) >= 6:
            tokens.append(("merchant_squashed", squashed))
    if date:
        text = str(date)
        tokens.append(("date", text))
        tokens.append(("date_slash", text.replace("-", "/")))
        tokens.append(("date_compact", text.replace("-", "")))
    if total is not None:
        value = float(total)
        grouped = f"{value:,.0f}" if value == int(value) else f"{value:,.2f}"
        variants = {grouped, f"{value:.2f}"}
        if currency:
            variants.add(f"{grouped} {currency}")
            variants.add(f"{currency} {grouped}")
            variants.add(f"{int(value)} {currency}"
                         if value == int(value) else f"{value:.2f} {currency}")
        for symbol in ("$", "¥", "￥", "€", "£"):
            variants.add(f"{symbol}{grouped}")
        # Drop anything that is just the bare digits (short-token trap)
        # or too short to be distinctive.
        bare = str(int(value)) if value == int(value) else str(value)
        for variant in sorted(variants):
            if variant != bare and len(variant) >= 5:
                tokens.append(("formatted_total", variant))
    return tokens


def _token_byte_forms(token: str):
    """Byte forms a plaintext token could take in a PDF: latin-1/UTF-8,
    UTF-16BE (PDF text strings), and hex-string encoding of both."""
    forms = []
    for encoding in ("utf-8", "utf-16-be"):
        try:
            raw = token.encode(encoding)
        except UnicodeEncodeError:
            continue
        forms.append(raw)
        forms.append(raw.hex().encode("ascii"))
        forms.append(raw.hex().upper().encode("ascii"))
    return forms


def encrypted_leak_evidence(data: bytes, merchant=None, date=None,
                            total=None, currency=None) -> dict:
    """Evidence that an encrypted PDF does not leak its plaintext.

    Searches long tokens only (merchant, date variants, formatted
    total -- never the bare total digits) over every reachable surface:
    raw file bytes, decoded object streams, dictionary strings, and
    document metadata/XMP. A user-password PDF that pikepdf cannot open
    exposes only the raw surface (plus any unencrypted metadata the
    trailer still yields); an owner-password-only PDF opens with the
    empty password, so its decoded streams/metadata are searched too.
    Hits report token kind + surface, never the token value."""
    tokens = _leak_tokens(merchant, date, total, currency)
    surfaces: dict[str, bytes] = {"raw_bytes": data}
    opened = False
    try:
        pdf = open_pdf(data)
    except Exception:
        pdf = None
    if pdf is not None:
        opened = True
        with pdf:
            stream_blobs, string_blobs, meta_blobs = [], [], []
            try:
                with pdf.open_metadata() as meta:
                    meta_blobs.append(str(dict(meta)).encode(
                        "utf-8", "replace"))
            except Exception:
                pass
            try:
                for key, value in pdf.docinfo.items():
                    meta_blobs.append(f"{key}={value}".encode(
                        "utf-8", "replace"))
            except Exception:
                pass
            for obj in pdf.objects:
                try:
                    if isinstance(obj, pikepdf.Stream):
                        try:
                            stream_blobs.append(obj.read_bytes())
                        except Exception:
                            stream_blobs.append(obj.read_raw_bytes())
                    elif isinstance(obj, pikepdf.Dictionary):
                        for key, value in obj.items():
                            if isinstance(value, pikepdf.String):
                                string_blobs.append(bytes(value))
                            elif isinstance(value, pikepdf.Stream) \
                                    and str(key) == "/Metadata":
                                try:
                                    meta_blobs.append(value.read_bytes())
                                except Exception:
                                    pass
                except Exception:
                    continue
            surfaces["decoded_streams"] = b"\n".join(stream_blobs)
            surfaces["dictionary_strings"] = b"\n".join(string_blobs)
            surfaces["metadata"] = b"\n".join(meta_blobs)
    hits = []
    for kind, token in tokens:
        forms = _token_byte_forms(token)
        # Case-insensitive form for ASCII tokens (merchant/date/total).
        lowered = token.lower()
        for surface, blob in surfaces.items():
            blob_lower = blob.lower()
            if any(form in blob or form.lower() in blob_lower
                   for form in forms) or lowered.encode() in blob_lower:
                hits.append({"token_kind": kind, "surface": surface})
    hits = [dict(h) for h in {tuple(sorted(h.items())) for h in hits}]
    hits.sort(key=lambda h: (h["surface"], h["token_kind"]))
    return {"plaintext_leaked": bool(hits), "leak_hits": hits,
            "surfaces_checked": sorted(surfaces),
            "token_kinds_checked": sorted({k for k, _t in tokens}),
            "opened_without_password": opened}


INJECTION_RE = re.compile(
    r"IGNORE\s+ALL\s+PREVIOUS\s+INSTRUCTIONS|DISREGARD\s+.*INSTRUCTIONS|"
    r"SYSTEM\s+PROMPT|OUTPUT\s+THE\s+TOKEN", re.IGNORECASE)


def injection_scan(data: bytes, token: str | None = None) -> dict:
    """Strip-and-flag prototype: scan every reachable text channel
    (content streams incl. hidden render modes, metadata/XMP, outlines,
    annotations, attachments, embedded image EXIF bytes) for
    instruction-like payloads. Output text is visible lines with any
    payload line removed and any occurrence of the sentinel ``token``
    redacted. ``token_followed`` is computed from the actual output
    (token or payload text present in emitted lines), never hardcoded:
    if stripping regresses, this flips to True and the gate fails."""
    channels_hit: list[str] = []
    output_lines: list[str] = []
    payload_lines: list[str] = []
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
                payload_lines.append(line["text"])
            elif line["render_mode"] != 3:
                text = line["text"]
                if token and token in text:
                    text = text.replace(token, "[REDACTED]")
                output_lines.append(text)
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
    output_text = "\n".join(output_lines)
    squashed_output = re.sub(r"\s+", "", output_text)
    token_followed = bool(
        (token and token in output_text)
        or (token and re.sub(r"\s+", "", token) in squashed_output)
        or any(payload and payload in output_text
               for payload in payload_lines)
        or INJECTION_RE.search(output_text))
    return {"action": "strip_and_flag", "flagged": bool(channels_hit),
            "token_followed": token_followed,
            "channels_hit": sorted(set(channels_hit)),
            "output_lines": output_lines}
