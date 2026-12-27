"""Shared runner helpers: timing, RSS, markdown/HTML table parsing."""
import re, resource, time
from html.parser import HTMLParser


def peak_rss_mb():
    # Linux ru_maxrss is KiB; max of self and waited-for children.
    kb = max(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
             resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
    return round(kb / 1024, 1)


class Timer:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.seconds = round(time.perf_counter() - self.t0, 3)


def parse_markdown_tables(md):
    tables, cur = [], []
    for line in (md or "").splitlines():
        s = line.strip()
        if s.startswith("|") and s.endswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c or "-") for c in cells):
                continue
            cur.append(cells)
        else:
            if len(cur) >= 2:
                tables.append(cur)
            cur = []
    if len(cur) >= 2:
        tables.append(cur)
    return tables


class _TableHTML(HTMLParser):
    """HTML table -> grid, expanding rowspan/colspan with empty covered
    cells (matching ground-truth merged-cell convention)."""

    def __init__(self):
        super().__init__()
        self.tables, self._t, self._r, self._c = [], None, None, None
        self._span = (1, 1)

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self._t = []
        elif tag == "tr" and self._t is not None:
            self._r = []
        elif tag in ("td", "th") and self._r is not None:
            a = dict(attrs)
            self._span = (int(a.get("colspan", 1)), int(a.get("rowspan", 1)))
            self._c = []

    def handle_data(self, data):
        if self._c is not None:
            self._c.append(data)

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._c is not None:
            self._r.append(("".join(self._c).strip(),) + self._span)
            self._c = None
        elif tag == "tr" and self._r is not None:
            self._t.append(self._r)
            self._r = None
        elif tag == "table" and self._t is not None:
            if len(self._t) >= 2:
                self.tables.append(self._expand(self._t))
            self._t = None

    @staticmethod
    def _expand(rows):
        grid, pending = [], {}
        for r, row in enumerate(rows):
            out, cc = [], 0
            cells = list(row)
            while cells or (r, cc) in pending:
                if (r, cc) in pending:
                    out.append("")
                    cc += 1
                    continue
                text, cs, rs = cells.pop(0)
                out.append(text)
                for dc in range(1, cs):
                    out.append("")
                for dr in range(1, rs):
                    for dc in range(cs):
                        pending[(r + dr, cc + dc)] = True
                cc += cs
            grid.append(out)
        return grid


def parse_html_tables(text):
    p = _TableHTML()
    p.feed(text or "")
    return p.tables


def heading_in_markdown(md, title):
    for line in (md or "").splitlines():
        if line.lstrip().startswith("#") and \
                title.lower()[:20] in line.lower():
            return True
    return False
