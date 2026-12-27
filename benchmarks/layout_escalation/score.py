#!/usr/bin/env python3
"""U4.3 scorer: engine results JSON vs synthetic ground truth.

Result schema per engine file:
{"engine": str, "config": {...}, "cold_seconds": float,
 "peak_rss_mb": float, "docs": {doc_id: {"tables": [[[cell]]],
 "text": str, "heading_found": bool, "seconds": float, "error": str?}}}
"""
import json, re, statistics, sys
from collections import Counter, defaultdict
from pathlib import Path


def norm(s):
    s = str(s or "").strip().lower()
    s = s.replace("$", "").replace(",", "").replace("¥", "")
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"(\d)\.0+$", r"\1", s)
    return s.strip(" .")


def f1(tp, pred_n, gt_n):
    if pred_n == 0 and gt_n == 0:
        return 1.0
    if tp == 0:
        return 0.0
    p, r = tp / pred_n, tp / gt_n
    return 2 * p * r / (p + r)


def table_scores(gt_tables, pred_tables):
    """Best-match each GT table to a predicted table by text-cell F1."""
    out = []
    used = set()
    for gt in gt_tables:
        gt_text = Counter(norm(c) for row in gt for c in row if norm(c))
        gt_pos = Counter((r, cc, norm(c)) for r, row in enumerate(gt)
                         for cc, c in enumerate(row) if norm(c))
        best, best_i = None, None
        for i, pred in enumerate(pred_tables):
            if i in used:
                continue
            pred_text = Counter(norm(c) for row in pred for c in row
                                if norm(c))
            tp = sum((gt_text & pred_text).values())
            score = f1(tp, sum(pred_text.values()), sum(gt_text.values()))
            if best is None or score > best[0]:
                pred_pos = Counter((r, cc, norm(c))
                                   for r, row in enumerate(pred)
                                   for cc, c in enumerate(row) if norm(c))
                tp_pos = sum((gt_pos & pred_pos).values())
                best = (score,
                        f1(tp_pos, sum(pred_pos.values()),
                           sum(gt_pos.values())),
                        len(pred) == len(gt),
                        bool(pred) and len(pred[0]) == len(gt[0]))
                best_i = i
        if best is None:
            out.append((0.0, 0.0, False, False))
        else:
            used.add(best_i)
            out.append(best)
    return out


def reading_order(blocks, text):
    """Pairwise accuracy of GT block anchors in output order."""
    hay = re.sub(r"\s+", " ", text.lower())
    pos = []
    for b in blocks:
        anchor = " ".join(re.sub(r"\s+", " ", b.lower()).split()[:4])
        pos.append(hay.find(anchor))
    found = [p for p in pos if p >= 0]
    pairs = correct = 0
    idx = [i for i, p in enumerate(pos) if p >= 0]
    for a in range(len(idx)):
        for b in range(a + 1, len(idx)):
            pairs += 1
            if pos[idx[a]] < pos[idx[b]]:
                correct += 1
    return {"pairwise": correct / pairs if pairs else None,
            "blocks_found": len(found), "blocks_total": len(blocks)}


def score(gt, result):
    per_doc, by_class = {}, defaultdict(list)
    for doc in gt["docs"]:
        r = result["docs"].get(doc["id"], {})
        # Strip HTML markup so tag-attached tokens (MinerU span tables)
        # do not penalise token recall / reading order.
        text = re.sub(r"<[^>]+>", " ", r.get("text", ""))
        ts = table_scores(doc["tables"], r.get("tables", []))
        ro = reading_order(doc["blocks"], text)
        hay_tokens = Counter(norm(t) for t in re.split(r"\s+", text)
                             if norm(t))
        gt_tokens = Counter(norm(t) for t in doc["tokens"] if norm(t))
        token_recall = (sum((gt_tokens & hay_tokens).values())
                        / sum(gt_tokens.values())) if gt_tokens else 1.0
        d = {"class": doc["class"],
             "cell_text_f1": statistics.mean(t[0] for t in ts),
             "cell_pos_f1": statistics.mean(t[1] for t in ts),
             "rows_exact": all(t[2] for t in ts),
             "cols_exact": all(t[3] for t in ts),
             "table_count_ok": len(r.get("tables", [])) == len(doc["tables"]),
             "reading_pairwise": ro["pairwise"],
             "blocks_found": ro["blocks_found"],
             "blocks_total": ro["blocks_total"],
             "token_recall": token_recall,
             "heading_found": bool(r.get("heading_found")),
             "seconds": r.get("seconds"),
             "error": r.get("error")}
        per_doc[doc["id"]] = d
        by_class[doc["class"]].append(d)

    def agg(ds):
        secs = [d["seconds"] for d in ds if d["seconds"] is not None]
        pw = [d["reading_pairwise"] for d in ds
              if d["reading_pairwise"] is not None]
        return {"n": len(ds),
                "cell_text_f1": round(statistics.mean(
                    d["cell_text_f1"] for d in ds), 4),
                "cell_pos_f1": round(statistics.mean(
                    d["cell_pos_f1"] for d in ds), 4),
                "rows_exact_rate": round(statistics.mean(
                    d["rows_exact"] for d in ds), 4),
                "cols_exact_rate": round(statistics.mean(
                    d["cols_exact"] for d in ds), 4),
                "table_count_ok_rate": round(statistics.mean(
                    d["table_count_ok"] for d in ds), 4),
                "reading_pairwise": round(statistics.mean(pw), 4) if pw
                else None,
                "blocks_found_rate": round(
                    sum(d["blocks_found"] for d in ds)
                    / sum(d["blocks_total"] for d in ds), 4),
                "token_recall": round(statistics.mean(
                    d["token_recall"] for d in ds), 4),
                "heading_rate": round(statistics.mean(
                    d["heading_found"] for d in ds), 4),
                "median_seconds": round(statistics.median(secs), 3)
                if secs else None,
                "mean_seconds": round(statistics.mean(secs), 3)
                if secs else None,
                "errors": sum(1 for d in ds if d["error"])}

    return {"engine": result["engine"], "config": result.get("config", {}),
            "cold_seconds": result.get("cold_seconds"),
            "peak_rss_mb": result.get("peak_rss_mb"),
            "overall": agg(list(per_doc.values())),
            "by_class": {k: agg(v) for k, v in sorted(by_class.items())},
            "per_doc": per_doc}


if __name__ == "__main__":
    gt = json.loads(Path(sys.argv[1]).read_text())
    for path in sys.argv[2:]:
        result = json.loads(Path(path).read_text())
        s = score(gt, result)
        out = Path(path).with_suffix(".score.json")
        out.write_text(json.dumps(s, indent=1, ensure_ascii=False))
        print(result["engine"], json.dumps(s["overall"]))
        for cls, a in s["by_class"].items():
            print(f"  {cls}: textF1={a['cell_text_f1']} "
                  f"posF1={a['cell_pos_f1']} tok={a['token_recall']} "
                  f"ro={a['reading_pairwise']} med_s={a['median_seconds']}")
