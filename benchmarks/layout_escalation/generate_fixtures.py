#!/usr/bin/env python3
"""U4.3 synthetic layout fixtures. Deterministic; no private data.

Generates 21 one-page PDFs (7 classes x 3 variants) + ground_truth.json.
Deps: reportlab, Pillow (pinned in pins.json, installed in a throwaway venv).
"""
import json, random, sys
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

W, H = A4
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "fixtures_gen")
OUT.mkdir(parents=True, exist_ok=True)
rng = random.Random(20261227)

ITEMS = ["Widget", "Gadget", "Bracket", "Cable", "Sensor", "Panel", "Motor",
         "Valve", "Gasket", "Switch", "Housing", "Filter"]
REGIONS = ["North", "South", "East", "West", "Central", "Coastal"]
DOCS = []


def money(v):
    return f"{v:,.2f}"


def draw_table(c, x, y_top, col_w, rows, ruled=True, font="Helvetica",
               size=10, header_bold=True, row_h=20, spans=None):
    """rows: list[list[str]]; spans: {(r,c): (colspan,rowspan)} merged cells.
    Returns y below table. y_top is top edge."""
    nrows, ncols = len(rows), len(rows[0])
    covered = set()
    if spans:
        for (r, cc), (cs, rs) in spans.items():
            for dr in range(rs):
                for dc in range(cs):
                    if dr or dc:
                        covered.add((r + dr, cc + dc))
    xs = [x]
    for w in col_w:
        xs.append(xs[-1] + w)
    for r, row in enumerate(rows):
        y = y_top - r * row_h
        for cc, cell in enumerate(row):
            if (r, cc) in covered:
                continue
            cs, rs = (spans or {}).get((r, cc), (1, 1))
            bold = header_bold and r == 0
            # Droid fallback has no ASCII digits; use Helvetica for ASCII.
            cell_font = "Helvetica" if str(cell).isascii() else font
            c.setFont(cell_font + ("-Bold" if bold and cell_font == "Helvetica"
                                   else ""), size)
            c.drawString(xs[cc] + 5, y - row_h + 6, str(cell))
            if ruled:
                c.rect(xs[cc], y - rs * row_h, xs[cc + cs] - xs[cc],
                       rs * row_h)
    return y_top - nrows * row_h


def page(c, title):
    c.setFont("Helvetica-Bold", 16)
    c.drawString(56, H - 64, title)
    c.setFont("Helvetica", 10)


def finish(c, doc_id, cls, title, blocks, tables, extra_tokens=()):
    c.showPage()
    c.save()
    tokens = []
    for b in blocks:
        tokens += b.split()
    for t in tables:
        for row in t:
            for cell in row:
                tokens += str(cell).split()
    tokens += list(extra_tokens)
    DOCS.append({"id": doc_id, "class": cls, "file": f"{doc_id}.pdf",
                 "title": title, "blocks": blocks, "tables": tables,
                 "tokens": tokens})


def variant_data(v):
    items = rng.sample(ITEMS, 6)
    rows = []
    for it in items:
        qty = rng.randint(2, 40)
        price = round(rng.uniform(3, 220), 2)
        rows.append([it, str(qty), money(price), money(qty * price)])
    return items, rows


for v in range(3):
    items, rows = variant_data(v)
    # 1. ruled table
    doc = f"ruled_{v}"
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    title = f"Quarterly Inventory Report {v + 1}"
    page(c, title)
    intro = f"This report summarises stock levels for warehouse {v + 1}."
    c.drawString(56, H - 92, intro)
    table = [["Item", "Qty", "Unit Price", "Amount"]] + rows[:5]
    draw_table(c, 56, H - 120, [180, 70, 110, 110], table, ruled=True)
    note = "All amounts are in dollars and exclude tax."
    c.drawString(56, H - 120 - 6 * 20 - 24, note)
    finish(c, doc, "ruled_table", title, [title, intro, note], [table])

    # 2. borderless table
    doc = f"borderless_{v}"
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    title = f"Regional Sales Summary {v + 1}"
    page(c, title)
    intro = "Sales by region for the current quarter are shown below."
    c.drawString(56, H - 92, intro)
    table = [["Region", "Orders", "Revenue"]] + [
        [r, str(rng.randint(40, 900)), money(rng.uniform(1000, 90000))]
        for r in REGIONS]
    draw_table(c, 56, H - 124, [180, 110, 140], table, ruled=False)
    note = "Revenue figures are preliminary and unaudited."
    c.drawString(56, H - 124 - 7 * 20 - 24, note)
    finish(c, doc, "borderless_table", title, [title, intro, note], [table])

    # 3. span table (merged header + rowspan group labels)
    doc = f"span_{v}"
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    title = f"Production Schedule {v + 1}"
    page(c, title)
    intro = "Planned output by line and shift for next week."
    c.drawString(56, H - 92, intro)
    table = [["Line", "Shift Output", "", "Total"],
             ["", "Day", "Night", ""],
             ["Alpha", "120", "80", "200"],
             ["", "110", "90", "200"],
             ["Beta", "95", "65", "160"],
             ["", "100", "70", "170"]]
    spans = {(0, 1): (2, 1), (0, 0): (1, 2), (0, 3): (1, 2),
             (2, 0): (1, 2), (4, 0): (1, 2)}
    draw_table(c, 56, H - 120, [120, 110, 110, 110], table, ruled=True,
               spans=spans)
    note = "Totals include planned maintenance downtime."
    c.drawString(56, H - 120 - 6 * 20 - 24, note)
    # GT keeps merged-cell text once, empty covered cells stay empty.
    finish(c, doc, "span_table", title, [title, intro, note], [table])

    # 4. two-column reading order
    doc = f"columns_{v}"
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    title = f"Maintenance Bulletin {v + 1}"
    page(c, title)
    left = [f"Section one describes inspection step {v + 1} in detail.",
            "Technicians must record torque values after each check.",
            "Replacement seals are stored in cabinet four."]
    right = ["Section two covers lubrication intervals for bearings.",
             "Use only the approved synthetic grease for this unit.",
             "Report abnormal vibration to the shift supervisor."]
    y = H - 110
    c.setFont("Helvetica", 10)
    import textwrap
    for para in left:
        for line in textwrap.wrap(para, 34):
            c.drawString(56, y, line); y -= 15
        y -= 10
    y = H - 110
    for para in right:
        for line in textwrap.wrap(para, 34):
            c.drawString(310, y, line); y -= 15
        y -= 10
    table = [["Check", "Interval"], ["Torque", "Weekly"],
             ["Grease", "Monthly"]]
    draw_table(c, 56, 300, [180, 140], table, ruled=True)
    finish(c, doc, "two_column", title,
           [title] + left + right, [table])

    # 5. invoice KV + items
    doc = f"invoice_{v}"
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    title = f"Invoice INV-2026-{100 + v}"
    page(c, title)
    kv = [f"Customer: Example Trading Company {v + 1}",
          f"Date: 2026-12-{10 + v}",
          "Terms: Net 30 days"]
    y = H - 92
    for line in kv:
        c.drawString(56, y, line); y -= 16
    table = [["Description", "Qty", "Unit Price", "Amount"]] + rows[:4]
    subtotal = sum(float(r[3].replace(",", "")) for r in rows[:4])
    tax = round(subtotal * 0.1, 2)
    yb = draw_table(c, 56, y - 12, [180, 70, 110, 110], table, ruled=True)
    totals = [f"Subtotal: {money(subtotal)}", f"Tax: {money(tax)}",
              f"Total Due: {money(subtotal + tax)}"]
    y = yb - 24
    for line in totals:
        c.drawString(330, y, line); y -= 16
    finish(c, doc, "invoice", title, [title] + kv + totals, [table])

    # 6. scanned image-only table (Pillow render, OCR required)
    from PIL import Image, ImageDraw, ImageFont
    doc = f"scanned_{v}"
    scale = 3
    img = Image.new("RGB", (int(W * scale), int(H * scale)), "white")
    d = ImageDraw.Draw(img)
    try:
        fb = ImageFont.truetype(
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 44)
        fr = ImageFont.truetype(
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 30)
    except OSError:
        fb = fr = ImageFont.load_default()
    title = f"Delivery Note {v + 1}"
    d.text((160, 140), title, fill="black", font=fb)
    intro = "Goods received at the loading dock are listed below."
    d.text((160, 230), intro, fill="black", font=fr)
    table = [["Item", "Qty", "Weight"]] + [
        [r[0], r[1], f"{rng.randint(2, 90)} kg"] for r in rows[:5]]
    col_x = [160, 700, 950, 1250]
    y0, rh = 320, 62
    for r, row in enumerate(table):
        for cc, cell in enumerate(row):
            d.text((col_x[cc] + 14, y0 + r * rh + 14), str(cell),
                   fill="black", font=fb if r == 0 else fr)
            d.rectangle([col_x[cc], y0 + r * rh, col_x[cc + 1],
                         y0 + (r + 1) * rh], outline="black", width=3)
    note = "Please sign and return one copy to the office."
    d.text((160, y0 + 6 * rh + 40), note, fill="black", font=fr)
    img = img.rotate(0.4 if v == 1 else 0, expand=False, fillcolor="white")
    png = OUT / f"{doc}.png"
    img.save(png, dpi=(216, 216))
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    c.drawImage(str(png), 0, 0, width=W, height=H)
    finish(c, doc, "scanned_table", title, [title, intro, note], [table])
    png.unlink()

    # 7. CJK born-digital table
    doc = f"cjk_{v}"
    cjk_font = "NotoSerifCJK"
    if cjk_font not in pdfmetrics.getRegisteredFontNames():
        # Droid Sans Fallback: glyf-outline TTF (reportlab cannot embed the
        # CFF-outline Noto CJK TTCs). Covers ja/zh glyphs used here.
        pdfmetrics.registerFont(TTFont(
            cjk_font, "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf"))
    c = canvas.Canvas(str(OUT / f"{doc}.pdf"), pagesize=A4)
    title = f"在庫レポート {v + 1}"
    c.setFont(cjk_font, 16)
    c.drawString(56, H - 64, title)
    intro = "今月の在庫状況を以下に示します。"
    c.setFont(cjk_font, 11)
    c.drawString(56, H - 92, intro)
    table = [["品目", "数量", "単価", "金額"],
             ["ねじ", "120", "15", "1800"],
             ["ボルト", "80", "25", "2000"],
             ["ワッシャー", "200", "5", "1000"],
             ["ナット", "150", "8", "1200"]]
    draw_table(c, 56, H - 120, [160, 90, 90, 110], table, ruled=True,
               font=cjk_font, size=11, header_bold=False)
    note = "金額は税抜きです。"
    c.setFont(cjk_font, 11)
    c.drawString(56, H - 120 - 5 * 20 - 24, note)
    finish(c, doc, "cjk_table", title, [title, intro, note], [table])

gt = {"seed": 20261227, "docs": DOCS}
(OUT / "ground_truth.json").write_text(
    json.dumps(gt, ensure_ascii=False, indent=1))
print(f"generated {len(DOCS)} docs in {OUT}")
