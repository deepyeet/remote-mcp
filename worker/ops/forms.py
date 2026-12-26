"""form_inspect / form_fill ops (U3.2) -- checkpoint skeleton.

Implementation in progress on branch doc-u32: CJK Type0 appearances,
flat-form registration, signed/DocMDP fail-closed policy (plan v3).
"""

from __future__ import annotations

from typing import Any

OP_SPEC = [
    {"tool": "form_inspect", "slot": "light"},
    {"tool": "form_fill", "slot": "heavy"},
]


def run(ctx: Any) -> dict[str, Any]:
    try:
        from worker.supervisor import OpError
    except Exception:  # flat layout
        from supervisor import OpError  # type: ignore
    raise OpError("missing_dependency", "U3.2 forms implementation in progress")
