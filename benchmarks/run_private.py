#!/usr/bin/env python3
"""Contained private-receipt validation runner (U0.2; executes post-U2.7).

Hard rules, all fail-closed:
- Refuses to run without --confirm-contained AND detected containment:
  a container marker file (/.dockerenv or /run/.containerenv) AND
  network-none evidence from the kernel: /sys/class/net contains no
  non-loopback interface at all. Any non-lo interface -- up, down,
  "unknown" (e.g. WireGuard/Tailscale TUN), or unreadable -- counts as
  network present. Environment variables are never consulted: they are
  settable by the caller and prove nothing about the network namespace.
  The flag alone is never sufficient.
- Refuses any output path inside a git worktree (stronger than refusing
  git-tracked paths only; private reports never land in a repo).
- Scrubs card-digit-like sequences from the report before writing,
  including JSON numbers, fullwidth digits/separators (NFKC-normalized),
  dot/underscore/double-space separators, and masked/partial PANs
  (including Japanese multiplication-sign masks and spaced BINs).
  Separators are horizontal only: a newline never bridges digit groups,
  so a total on one line and a date on the next are not fused into a
  false card number. Dashed/spaced sequences of 20+ digits are consumed
  whole, not truncated at the 19-digit PAN maximum.
- Never prints private content: stdout carries counts and status only,
  never file names, paths, field values, or report bodies. All error
  paths emit sanitized JSON; no tracebacks, no echoed paths.
- Output is written atomically (mkstemp 0600 + link, never overwrite)
  into a parent directory created mode 0700 when this runner creates it.

The engine that produces the raw report runs inside the same container
(U2.7 gate); this runner validates/scrubs/persists it and inventories the
staged input by count and total size only.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import tempfile
import unicodedata
from pathlib import Path

REDACTED = "[CARD-REDACTED]"
# Separators OCR/Japanese receipts produce between digit groups: any run of
# horizontal whitespace (incl. double space/tab), dashes (ASCII + Unicode),
# dot, underscore. Newlines are deliberately excluded so digit groups on
# adjacent lines (e.g. a total above a date) never bridge into a false PAN.
_SEP = r"[ \t\u00a0\u2000-\u200a\u202f\u205f\u3000\-._\u2010-\u2015\u2212]*"
# 13+ digits allowing separator runs between digits (card-like). No upper
# bound: a 20+-digit dashed/spaced sequence is consumed whole instead of
# leaving its trailing groups behind.
CARD_LIKE = re.compile(r"(?<!\d)(?:\d" + _SEP + r"){12,}\d(?!\d)")
LONG_DIGITS = re.compile(r"\d{12,}")
# Mask glyphs include the Japanese receipt multiplication sign and its
# cross variants alongside *, x/X, and bullets.
_MASK_CHAR = r"[*xX\u2022\u25cf\u00d7\u2715\u2716\u2717\u2718]"
# A mask run of 2+ glyphs, allowing separators between glyphs/groups:
# ******, **** ****, * * * * * *, xxxxxx, and the multiplication-sign forms.
_MASK_SEQ = _MASK_CHAR + r"(?:" + _SEP + _MASK_CHAR + r")+"
# Visible prefix before a mask: contiguous 4-8 digits, or a spaced BIN
# (4111 11, 4111 1111, 4111-11). With no last4, require the full 6+-digit
# BIN so short numbers followed by a mask-like mark are left alone.
_PREFIX = r"(?:\d{4}" + _SEP + r"\d{2,4}|\d{4,8})"
_BIN = r"(?:\d{4}" + _SEP + r"\d{2,4}|\d{6,8})"
_NOT_MASK = r"(?<![\w*\u00d7\u2715\u2716\u2717\u2718])"
# Masked/partial PANs: ****-****-****-4242, 411111******1111,
# 4111-XXXX-XXXX-1111, ****4242, BIN+mask with no last4 (411111******,
# 4111 11 ******), and multiplication-sign masks in each of those shapes.
MASKED_PAN = re.compile(
    _NOT_MASK + r"(?:" + _PREFIX + _SEP + r")?" + _MASK_SEQ + _SEP
    + r"\d{4}(?!\d)"
    r"|" + _NOT_MASK + _BIN + _SEP + _MASK_SEQ
    + r"(?![\w*\u00d7\u2715\u2716\u2717\u2718])")


def scrub_text(text: str) -> str:
    # NFKC folds fullwidth digits/hyphens/ideographic space to ASCII forms
    # so Japanese-receipt OCR variants match the patterns above.
    text = unicodedata.normalize("NFKC", text)
    text = MASKED_PAN.sub(REDACTED, text)
    text = CARD_LIKE.sub(REDACTED, text)
    return LONG_DIGITS.sub(REDACTED, text)


def _scrub_number(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return REDACTED if len(str(abs(value))) >= 12 else value
    if isinstance(value, float):
        # Only a finite float large enough to carry a card number is
        # scrubbed. Digit count must not decide: high-precision metrics
        # (e.g. 0.123456789012345, 123456789.123456) are preserved.
        if math.isfinite(value) and abs(value) >= 1e11:
            return REDACTED
        return value
    return value


def scrub_value(value):
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, (int, float)):
        return _scrub_number(value)
    if isinstance(value, list):
        return [scrub_value(v) for v in value]
    if isinstance(value, dict):
        return {scrub_text(str(k)): scrub_value(v) for k, v in value.items()}
    return value


def non_loopback_interfaces(sys_net: Path = Path("/sys/class/net")) -> list[str]:
    """Every non-lo interface present, whatever its operstate.

    Under --network=none only lo exists in the namespace, so presence of
    any other interface (up/down/unknown/unreadable) is network evidence.
    An unreadable /sys/class/net fails closed as ["<unknown>"].
    """
    try:
        names = sorted(p.name for p in sys_net.iterdir())
    except OSError:
        return ["<unknown>"]
    return [name for name in names if name != "lo"]


def detect_containment(marker_paths=("/.dockerenv", "/run/.containerenv"),
                       sys_net: Path = Path("/sys/class/net")) -> dict:
    container = any(Path(p).exists() for p in marker_paths)
    interfaces = non_loopback_interfaces(sys_net)
    network_none = not interfaces
    return {"container_marker": container, "network_none": network_none,
            "interfaces_present": interfaces,
            "contained": bool(container and network_none)}


def inside_git_worktree(path: Path) -> bool:
    resolved = path.expanduser().resolve()
    for parent in [resolved, *resolved.parents]:
        if (parent / ".git").exists():
            return True
    return False


def inventory_input(input_dir: Path) -> dict:
    """Count and total size only; names/content never leave this function."""
    count = 0
    total = 0
    for entry in sorted(input_dir.rglob("*")):
        if entry.is_file() and not entry.is_symlink():
            count += 1
            total += entry.stat().st_size
    return {"file_count": count, "total_bytes": total}


def _refuse(message: str, **extra) -> int:
    print(json.dumps({"ok": False, "error": message, **extra}))
    return 1


def _reject_constant(name: str):
    raise ValueError(f"non-standard JSON constant {name}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-contained", action="store_true",
                        help="required; containment is still detected, not trusted")
    parser.add_argument("--input-dir", type=Path, required=True,
                        help="staged private input inside the container")
    parser.add_argument("--report-in", type=Path, required=True,
                        help="raw report JSON produced inside the container")
    parser.add_argument("--report-out", type=Path, required=True,
                        help="scrubbed report destination (outside any git worktree)")
    args = parser.parse_args(argv)

    if not args.confirm_contained:
        return _refuse("refused: --confirm-contained is required")
    containment = detect_containment()
    if not containment["contained"]:
        return _refuse(
            "refused: containment not detected "
            "(need container marker and --network=none)",
            container_marker=containment["container_marker"],
            network_none=containment["network_none"])
    try:
        if inside_git_worktree(args.report_out):
            return _refuse("refused: report output inside a git worktree")
        if args.report_out.exists() or args.report_out.is_symlink():
            return _refuse("refused: report output exists")
        if not args.input_dir.is_dir():
            return _refuse("refused: input dir missing")
        raw = json.loads(args.report_in.read_text(encoding="utf-8"),
                         parse_constant=_reject_constant)
        inventory = inventory_input(args.input_dir)
    except (OSError, ValueError):
        return _refuse("refused: private input unreadable")
    payload = {"schema_version": 1, "private_validation": True,
               "input_inventory": inventory, "report": scrub_value(raw)}
    parent = args.report_out.parent
    tmp_name = None
    try:
        created = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if created:
            os.chmod(parent, 0o700)
        fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".report-",
                                        suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp_name, args.report_out)  # atomic; fails if target exists
    except OSError:
        return _refuse("refused: report output unwritable")
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    print(json.dumps({"ok": True, "input_file_count": inventory["file_count"],
                      "report_written": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
