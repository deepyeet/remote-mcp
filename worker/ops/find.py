"""document_find op (U2.2): text / regex / PII / field location.

Regex mode uses a Thompson NFA (Pike VM simulation) implemented
here, giving RE2-style linear-time matching with no backtracking:
catastrophic patterns cannot blow up, and constructs RE2 rejects
(backreferences, lookaround, atomic groups, possessive quantifiers)
are refused with ``validation_failed`` instead of being silently
given different semantics. No RE2 binding is in the pinned worker
image and the Dockerfile/pyproject are U2.1-owned, so the engine
lives in this module; pattern length is capped at 256 chars by the
schema. Matching semantics: leftmost-longest, linear in
text x states. The 5 s regex budget is PER OP accumulated
matching time, shared across every line and page of one
invocation (``begin_op`` is
called once in ``run``; ``finditer`` does not reset it per line
and charges only its own matching time, so extraction or
variant-building between calls cannot starve it), and the op
deadline bounds the whole invocation on top of that.

Hidden text is never searched (strip_and_flag default; find has no
policy argument), and ``match_preview`` is PII-masked before it is
sliced to length. PII mode scans each page's lines joined, so a
value split across two PDF lines is one hit whose bbox covers the
first fragment. Signed documents are allowed (reads;
mutation-only refusal per plan Q-06/M-12).
"""

from __future__ import annotations

import importlib.util
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable

OP_SPEC = {"tool": "document_find", "slot": "light"}


def _load_core() -> Any:
    cached = sys.modules.get("u22_read_core")
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(
        "u22_read_core", Path(__file__).with_name("inspect.py")
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["u22_read_core"] = module
    spec.loader.exec_module(module)
    return module


core = _load_core()
OpError = core.OpError

REGEX_BUDGET_SEC = 5.0
MAX_PATTERN_STATES = 4000


# --- Thompson NFA regex ----------------------------------------------

class _PatternError(ValueError):
    pass


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


_CLASS_PREDS: dict[str, Callable[[str], bool]] = {
    "d": str.isdigit,
    "D": lambda c: not c.isdigit(),
    "w": _is_word,
    "W": lambda c: not _is_word(c),
    "s": str.isspace,
    "S": lambda c: not c.isspace(),
}

_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v", "0": "\0", "a": "\a"}


class _Parser:
    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self.pos = 0
        self.flags: set[str] = set()

    def error(self, message: str) -> _PatternError:
        return _PatternError(message)

    def peek(self) -> str:
        return self.pattern[self.pos] if self.pos < len(self.pattern) else ""

    def take(self) -> str:
        ch = self.peek()
        self.pos += 1
        return ch

    def parse(self) -> Any:
        node = self.parse_alt()
        if self.pos != len(self.pattern):
            raise self.error(f"unexpected {self.peek()!r} in pattern")
        return node

    def parse_alt(self) -> Any:
        branches = [self.parse_cat()]
        while self.peek() == "|":
            self.take()
            branches.append(self.parse_cat())
        return branches[0] if len(branches) == 1 else ("alt", branches)

    def parse_cat(self) -> Any:
        items = []
        while self.peek() and self.peek() not in "|)":
            items.append(self.parse_repeat())
        if not items:
            return ("empty",)
        return items[0] if len(items) == 1 else ("cat", items)

    def parse_repeat(self) -> Any:
        node = self.parse_atom()
        while True:
            ch = self.peek()
            if ch and ch in "*+?":
                self.take()
                lo, hi = {"*": (0, None), "+": (1, None), "?": (0, 1)}[ch]
            elif ch == "{":
                match = re.match(r"\{(\d+)(,(\d*))?\}", self.pattern[self.pos:])
                if not match:
                    break  # literal brace
                self.pos += match.end()
                lo = int(match.group(1))
                if match.group(2) is None:
                    hi: int | None = lo
                elif match.group(3) == "":
                    hi = None
                else:
                    hi = int(match.group(3))
                if hi is not None and hi < lo:
                    raise self.error("repeat range is inverted")
                if lo > 1000 or (hi is not None and hi > 1000):
                    raise self.error("repeat count exceeds 1000")
            else:
                break
            if self.peek() == "?":
                self.take()  # lazy marker: longest-match engine, no-op
            elif self.peek() == "+":
                raise self.error("possessive quantifiers are not supported (RE2)")
            if node[0] == "assert":
                raise self.error("cannot repeat a zero-width assertion")
            node = ("rep", node, lo, hi)
        return node

    def _char_node(self, ch: str) -> Any:
        if "i" in self.flags:
            folded = ch.casefold()
            return ("char", lambda c, f=folded: c.casefold() == f)
        return ("char", lambda c, target=ch: c == target)

    def parse_atom(self) -> Any:
        ch = self.take()
        if ch == "(":
            return self._parse_group()
        if ch == "[":
            return self._parse_class()
        if ch == ".":
            if "s" in self.flags:
                return ("char", lambda c: True)
            return ("char", lambda c: c != "\n")
        if ch == "^":
            return ("assert", "bol")
        if ch == "$":
            return ("assert", "eol")
        if ch == "\\":
            return self._parse_escape()
        if ch in "*+?":
            raise self.error(f"quantifier {ch!r} has nothing to repeat")
        return self._char_node(ch)

    def _parse_group(self) -> Any:
        saved_flags = set(self.flags)
        try:
            if self.peek() == "?":
                self.take()
                nxt = self.peek()
                if nxt in "=!":
                    raise self.error("lookahead is not supported (RE2)")
                if nxt == "<":
                    raise self.error("lookbehind/named groups use (?P<name>...)")
                if nxt == ">":
                    raise self.error("atomic groups are not supported (RE2)")
                if nxt == ":":
                    self.take()
                elif nxt == "P":
                    self.take()
                    if self.peek() == "=":
                        raise self.error("backreferences are not supported (RE2)")
                    if self.take() != "<":
                        raise self.error("malformed named group")
                    end = self.pattern.find(">", self.pos)
                    if end < 0:
                        raise self.error("malformed named group")
                    self.pos = end + 1
                else:
                    # Inline flags: (?i) or (?i:...) / (?i-m:...)
                    flag_chars = ""
                    while self.peek() and self.peek() in "imsx-":
                        flag_chars += self.take()
                    if not flag_chars:
                        raise self.error("unsupported group construct")
                    self._apply_flags(flag_chars)
                    if self.peek() == ")":
                        self.take()
                        # Flag directive applies to the rest of the
                        # enclosing group; do not restore here.
                        saved_flags = set(self.flags)
                        return ("empty",)
                    if self.take() != ":":
                        raise self.error("malformed flag group")
            node = self.parse_alt()
            if self.take() != ")":
                raise self.error("unbalanced parenthesis")
            return node
        finally:
            self.flags = saved_flags

    def _apply_flags(self, flag_chars: str) -> None:
        negate = False
        for ch in flag_chars:
            if ch == "-":
                negate = True
            elif ch in "ims":
                (self.flags.discard if negate else self.flags.add)(ch)
            elif ch == "x":
                raise self.error("verbose flag (?x) is not supported")

    def _parse_escape(self) -> Any:
        ch = self.take()
        if not ch:
            raise self.error("trailing backslash")
        if ch in _CLASS_PREDS:
            return ("char", _CLASS_PREDS[ch])
        if ch == "b":
            return ("assert", "wordb")
        if ch == "B":
            return ("assert", "nonwordb")
        if ch == "A":
            return ("assert", "bol")
        if ch in "zZ":
            return ("assert", "eol")
        if ch.isdigit():
            raise self.error("backreferences are not supported (RE2)")
        if ch in _ESCAPES:
            return self._char_node(_ESCAPES[ch])
        if ch == "x":
            hex_digits = self.pattern[self.pos:self.pos + 2]
            if len(hex_digits) != 2 or not all(
                c in "0123456789abcdefABCDEF" for c in hex_digits
            ):
                raise self.error("malformed \\x escape")
            self.pos += 2
            return self._char_node(chr(int(hex_digits, 16)))
        if ch == "u":
            hex_digits = self.pattern[self.pos:self.pos + 4]
            if len(hex_digits) != 4 or not all(
                c in "0123456789abcdefABCDEF" for c in hex_digits
            ):
                raise self.error("malformed \\u escape")
            self.pos += 4
            return self._char_node(chr(int(hex_digits, 16)))
        if ch.isalpha():
            raise self.error(f"unsupported escape \\{ch}")
        return self._char_node(ch)

    def _parse_class(self) -> Any:
        negate = False
        if self.peek() == "^":
            self.take()
            negate = True
        ranges: list[tuple[str, str]] = []
        preds: list[Callable[[str], bool]] = []
        first = True
        while True:
            ch = self.peek()
            if not ch:
                raise self.error("unterminated character class")
            if ch == "]" and not first:
                self.take()
                break
            first = False
            lo = self._class_char(preds)
            if lo is None:
                continue  # class escape like \d already recorded
            if self.peek() == "-" and self.pattern[self.pos + 1:self.pos + 2] not in ("", "]"):
                self.take()
                hi = self._class_char(preds)
                if hi is None:
                    raise self.error("class range endpoint cannot be a class escape")
                if ord(hi) < ord(lo):
                    raise self.error("character class range is inverted")
                ranges.append((lo, hi))
            else:
                ranges.append((lo, lo))
        ignore_case = "i" in self.flags

        def pred(c: str, ranges=ranges, preds=preds, negate=negate,
                 ignore_case=ignore_case) -> bool:
            candidates = {c, c.lower(), c.upper()} if ignore_case else {c}
            hit = any(
                lo <= cand <= hi for cand in candidates for lo, hi in ranges
            ) or any(p(c) for p in preds)
            return not hit if negate else hit

        return ("char", pred)

    def _class_char(self, preds: list[Callable[[str], bool]]) -> str | None:
        ch = self.take()
        if ch == "\\":
            esc = self.take()
            if esc in _CLASS_PREDS:
                preds.append(_CLASS_PREDS[esc])
                return None
            if esc in _ESCAPES:
                return _ESCAPES[esc]
            if esc.isdigit():
                raise self.error("backreferences are not supported (RE2)")
            if esc.isalpha():
                raise self.error(f"unsupported escape \\{esc} in class")
            return esc
        if ch == "[" and self.peek() == ":":
            raise self.error("POSIX classes [[:alpha:]] are not supported")
        return ch


class _Compiler:
    def __init__(self) -> None:
        # state: [kind, pred_or_assert, out, out1]
        self.states: list[list[Any]] = []

    def new_state(self, kind: str, value: Any = None) -> int:
        if len(self.states) >= MAX_PATTERN_STATES:
            raise _PatternError("pattern compiles to too many states")
        self.states.append([kind, value, None, None])
        return len(self.states) - 1

    def compile(self, node: Any) -> tuple[int, list[tuple[int, int]]]:
        kind = node[0]
        if kind == "empty":
            state = self.new_state("split")
            return state, [(state, 2)]
        if kind == "char":
            state = self.new_state("char", node[1])
            return state, [(state, 2)]
        if kind == "assert":
            state = self.new_state("assert", node[1])
            return state, [(state, 2)]
        if kind == "cat":
            start, outs = self.compile(node[1][0])
            for child in node[1][1:]:
                child_start, child_outs = self.compile(child)
                self._patch(outs, child_start)
                outs = child_outs
            return start, outs
        if kind == "alt":
            starts = []
            outs: list[tuple[int, int]] = []
            for branch in node[1]:
                branch_start, branch_outs = self.compile(branch)
                starts.append(branch_start)
                outs.extend(branch_outs)
            start = starts[-1]
            for branch_start in reversed(starts[:-1]):
                split = self.new_state("split")
                self.states[split][2] = branch_start
                self.states[split][3] = start
                start = split
            return start, outs
        if kind == "rep":
            _, child, lo, hi = node
            fragments: list[Any] = [child] * lo
            if hi is None:
                fragments.append(("star", child))
            else:
                fragments.extend([("opt", child)] * (hi - lo))
            if not fragments:
                return self.compile(("empty",))
            start, outs = self.compile(fragments[0])
            for fragment in fragments[1:]:
                frag_start, frag_outs = self.compile(fragment)
                self._patch(outs, frag_start)
                outs = frag_outs
            return start, outs
        if kind == "star":
            child_start, child_outs = self.compile(node[1])
            split = self.new_state("split")
            self.states[split][2] = child_start
            self._patch(child_outs, split)
            return split, [(split, 3)]
        if kind == "opt":
            child_start, child_outs = self.compile(node[1])
            split = self.new_state("split")
            self.states[split][2] = child_start
            return split, child_outs + [(split, 3)]
        raise _PatternError(f"internal: unknown node {kind!r}")

    def _patch(self, outs: list[tuple[int, int]], target: int) -> None:
        for state, slot in outs:
            self.states[state][slot] = target


class LinearRegex:
    """Leftmost-longest NFA regex; linear in text length x states."""

    def __init__(self, pattern: str) -> None:
        if len(pattern) > 256:
            raise _PatternError("pattern exceeds 256 characters")
        ast = _Parser(pattern).parse()
        compiler = _Compiler()
        start, outs = compiler.compile(ast)
        match = compiler.new_state("match")
        compiler._patch(outs, match)
        self.states = compiler.states
        self.start = start
        self.match_state = match
        self._budget_end: float | None = None
        self._budget_remaining: float | None = None
        self._steps = 0

    def begin_op(self) -> None:
        """Start the per-op regex budget (shared by all
        finditer calls).

        The budget charges accumulated matching time
        only: wall time between calls (page extraction,
        decoded-variant building, detector haystack
        preparation) is bounded by the op deadline, not
        by this budget, and must not starve a detector
        re-run whose actual matching is milliseconds.
        Total matching across the op still cannot exceed
        REGEX_BUDGET_SEC.
        """
        self._budget_remaining = REGEX_BUDGET_SEC
        self._budget_end = None
        self._steps = 0

    def _assert_ok(self, kind: str, text: str, pos: int) -> bool:
        if kind == "bol":
            return pos == 0 or text[pos - 1] == "\n"
        if kind == "eol":
            return pos == len(text) or text[pos] == "\n"
        before = pos > 0 and _is_word(text[pos - 1])
        after = pos < len(text) and _is_word(text[pos])
        if kind == "wordb":
            return before != after
        return before == after

    def _add_thread(
        self, state: int, start: int, text: str, pos: int,
        threads: dict[int, int],
    ) -> None:
        stack = [state]
        while stack:
            current = stack.pop()
            existing = threads.get(current)
            if existing is not None and existing <= start:
                continue
            threads[current] = start
            kind, value, out, out1 = self.states[current]
            if kind == "split":
                if out is not None:
                    stack.append(out)
                if out1 is not None:
                    stack.append(out1)
            elif kind == "assert":
                if out is not None and self._assert_ok(value, text, pos):
                    stack.append(out)

    def _search_from(self, text: str, pos: int) -> tuple[int, int] | None:
        threads: dict[int, int] = {}
        best: tuple[int, int] | None = None
        for i in range(pos, len(text) + 1):
            if best is None:
                self._add_thread(self.start, i, text, i, threads)
            match_start = threads.get(self.match_state)
            if match_start is not None:
                if best is None or match_start < best[0] or (
                    match_start == best[0] and i > best[1]
                ):
                    best = (match_start, i)
                threads = {
                    s: st for s, st in threads.items() if st <= best[0]
                }
            if i == len(text):
                break
            self._steps += max(1, len(threads))
            if (
                self._steps % 8192 < max(1, len(threads))
                and self._budget_end is not None
                and time.monotonic() > self._budget_end
            ):
                raise OpError("timeout", "regex matching exceeded its time budget")
            nxt: dict[int, int] = {}
            ch = text[i]
            for state, start in threads.items():
                kind, pred, out, _out1 = self.states[state]
                if kind == "char" and out is not None and pred(ch):
                    self._add_thread(out, start, text, i + 1, nxt)
            threads = nxt
            if not threads and best is not None:
                break
        return best

    def finditer(self, text: str) -> list[tuple[int, int]]:
        # Per-op budget of accumulated matching time:
        # begin_op (or the first call) sets what is left,
        # each call charges its own matching wall time,
        # and time between calls charges nothing.
        if self._budget_remaining is None:
            self.begin_op()
        if self._budget_remaining <= 0:
            raise OpError(
                "timeout",
                "regex matching exceeded its time budget",
            )
        started = time.monotonic()
        self._budget_end = started + self._budget_remaining
        try:
            results: list[tuple[int, int]] = []
            pos = 0
            while pos <= len(text):
                found = self._search_from(text, pos)
                if found is None:
                    break
                results.append(found)
                start, end = found
                pos = end if end > start else end + 1
                if len(results) >= 10000:
                    break
            return results
        finally:
            self._budget_remaining -= (
                time.monotonic() - started
            )
            self._budget_end = None


def compile_regex(pattern: str) -> LinearRegex:
    try:
        return LinearRegex(pattern)
    except _PatternError as exc:
        raise OpError(
            "validation_failed", f"invalid regex: {exc}"
        ) from None


# --- PII rules (schema categories, shared with the masker) -----------
# Query categories are the schema names card_number / ssn / phone /
# email / bank_account / my_number / all; "card", "ipv4" and
# "ipv6" remain accepted aliases/extras. Patterns and checksum
# validation live in the core (inspect.py) next to mask_pii so
# detection and preview masking cannot drift apart (dotted and
# continuous variants included).

PII_QUERY_CATEGORIES = (
    "card_number", "ssn", "phone", "email", "bank_account",
    "my_number",
)


def visible_index_map(line: Any) -> tuple[str, list[Any]]:
    """Visible text (unstripped) plus the Char behind each character."""
    chars = [c for c in line.chars if c.channel is None]
    return "".join(c.ch for c in chars), chars


def match_bbox(chars: list[Any], start: int, end: int, geom: Any) -> list[float]:
    chosen = chars[start:end] or chars[max(0, start - 1):start] or chars[:1]
    if not chosen:
        return [0.0, 0.0, 1.0, 1.0]
    return core.clamp_bbox(
        [
            min(c.bbox[0] for c in chosen),
            min(c.bbox[1] for c in chosen),
            max(c.bbox[2] for c in chosen),
            max(c.bbox[3] for c in chosen),
        ],
        geom.width_pt,
        geom.height_pt,
    )


def casefold_map(text: str) -> tuple[str, list[int]]:
    """Casefolded text plus folded-index -> original-index map.

    Casefolding can expand a character (ß -> ss, ﬀ -> ff), so an
    index into ``text.casefold()`` is NOT an index into ``text``;
    using it directly shifts every later bbox/excerpt. The map
    gives the original character behind each folded character.
    """
    parts: list[str] = []
    index_map: list[int] = []
    for index, char in enumerate(text):
        folded = char.casefold()
        parts.append(folded)
        index_map.extend([index] * len(folded))
    return "".join(parts), index_map


def folded_span(
    index_map: list[int], folded_start: int, folded_end: int, text_len: int
) -> tuple[int, int]:
    """Map a folded-text span back to original-text indices."""
    if not index_map or folded_start >= len(index_map):
        return (text_len, text_len)
    start = index_map[max(0, folded_start)]
    if folded_end > folded_start:
        end = index_map[min(folded_end, len(index_map)) - 1] + 1
    else:
        end = start
    return (start, max(end, start))


def preview(text: str, start: int, end: int) -> str:
    # Mask a margined segment whole, then slice the window with
    # offsets mapped through the length-changing mask: slicing at
    # the original offsets shifts the window when a card/email
    # before the match shrinks under masking.
    return core.masked_window(text, start, end, context=40, limit=256)


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    deadline = core.Deadline(ctx)
    query = args.get("query", "")
    mode = args.get("mode", "text")
    max_hits = int(args.get("max_hits", 50))
    if not isinstance(query, str) or not (1 <= len(query) <= 256):
        raise OpError("validation_failed", "query must be 1..256 characters")

    regex = compile_regex(query) if mode == "regex" else None
    pii_rules: list[str] = []
    if mode == "pii":
        if query == "all":
            pii_rules = list(core.PII_CATEGORIES)
        elif query in PII_QUERY_CATEGORIES or query in (
                "card", "ipv4", "ipv6"):
            pii_rules = [core.PII_ALIASES.get(query, query)]
        else:
            raise OpError(
                "validation_failed",
                "pii query must be a category (card_number, ssn, "
                "phone, email, bank_account, my_number) or 'all'",
            )

    with core.open_document(ctx, args.get("source"), args) as doc:
        doc.require_content_access()
        artifact_id = doc.blob.artifact_id
        pages = core.parse_pages(args.get("pages"), doc.page_count)
        if regex is not None:
            regex.begin_op()  # one 5 s budget for the whole op
        hits: list[dict[str, Any]] = []
        total = 0
        unusable: list[int] = []

        def record(page: int, bbox: list[float], text_preview: str,
                   rule_id: str | None = None) -> None:
            nonlocal total
            total += 1
            if len(hits) < max_hits:
                hit: dict[str, Any] = {
                    "page": page,
                    "bbox": bbox,
                    "ref": core.hit_ref(artifact_id, page, bbox),
                    "match_preview": text_preview or "(match)",
                }
                if rule_id:
                    hit["rule_id"] = rule_id
                hits.append(hit)

        if mode == "field":
            page_by_objgen = {}
            if doc._pdf is not None:
                for index, page in enumerate(doc._pdf.pages, start=1):
                    page_by_objgen[page.objgen] = index
            for entry in core.form_fields(doc):
                if query.casefold() not in entry["name"].casefold():
                    continue
                page_no = page_by_objgen.get(entry["page_objgen"], 1)
                if page_no not in pages:
                    continue
                geom = doc.geometry[page_no - 1] if doc.geometry else None
                bbox = (
                    core.canonical_rect(entry["rect"], geom)
                    if entry["rect"] and geom
                    else [0.0, 0.0, 1.0, 1.0]
                )
                label = entry["name"]
                if entry["value"]:
                    label += " = " + entry["value"]
                # Mask the whole label before slicing it.
                label = core.mask_pii(core.clean_text(label, 4096))[:256]
                record(page_no, bbox, label, rule_id="field")
        elif doc.kind == "pdf":
            for page_no in pages:
                deadline.check()
                geom = doc.geometry[page_no - 1]
                lines = doc.page_lines(page_no, deadline)
                if not any(line.visible_text for line in lines):
                    unusable.append(page_no)
                if mode == "pii":
                    # Scan the page's lines joined: a card split
                    # across two PDF lines is one value, and a
                    # per-line scan finds neither half. Offsets
                    # map back to the line/char of each fragment;
                    # the hit bbox covers the first fragment.
                    line_texts = []
                    line_chars = []
                    for line in lines:
                        text, chars = visible_index_map(line)
                        line_texts.append(text)
                        line_chars.append(chars)
                    joined = "\n".join(line_texts)
                    origin: list[tuple[int, int] | None] = []
                    for line_index, text in enumerate(line_texts):
                        origin.extend(
                            (line_index, i) for i in range(len(text)))
                        origin.append(None)  # the join newline
                    for start, end, category in core.pii_spans(
                            joined, pii_rules, deadline):
                        first = next(
                            (origin[i] for i in range(start, end)
                             if i < len(origin) and origin[i] is not None),
                            None,
                        )
                        if first is None:
                            continue
                        line_index, char_index = first
                        fragment = []
                        for i in range(start, end):
                            if i >= len(origin) or origin[i] is None:
                                if fragment:
                                    break
                                continue
                            if origin[i][0] != line_index:
                                break
                            fragment.append(
                                line_chars[line_index][origin[i][1]])
                        bbox = match_bbox(
                            fragment, 0, len(fragment), geom) \
                            if fragment else match_bbox(
                                line_chars[line_index], char_index,
                                char_index + 1, geom)
                        record(
                            page_no, bbox, preview(joined, start, end),
                            rule_id=f"pii_{category}",
                        )
                    continue
                for line in lines:
                    text, chars = visible_index_map(line)
                    if not text.strip():
                        continue
                    spans: list[tuple[int, int, str | None]] = []
                    if mode == "text":
                        haystack, index_map = casefold_map(text)
                        needle = query.casefold()
                        start = 0
                        while True:
                            found = haystack.find(needle, start)
                            if found < 0:
                                break
                            span = folded_span(
                                index_map, found, found + len(needle),
                                len(text),
                            )
                            spans.append((span[0], span[1], None))
                            start = found + max(1, len(needle))
                    elif mode == "regex" and regex is not None:
                        spans = [(s, e, None) for s, e in regex.finditer(text)]
                    elif mode == "pii":
                        spans = []  # handled by the joined scan above
                    for start, end, rule_id in spans:
                        record(
                            page_no,
                            match_bbox(chars, start, end, geom),
                            preview(text, start, end),
                            rule_id=rule_id,
                        )
        else:
            unusable = list(pages)

        truncated = total > len(hits)
        data: dict[str, Any] = {
            "artifact_id": artifact_id,
            "hit_count": total,
            "unusable_pages": unusable[: core.MAX_PAGES],
            "hits": hits,
            "content_warning": core.CONTENT_WARNING,
            "truncated": truncated,
        }
        if truncated:
            data["truncation"] = core.truncation_meta(
                "item_limit", total, len(hits)
            )
        return {"data": data}
