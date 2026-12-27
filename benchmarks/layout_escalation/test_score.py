"""Scorer unit tests (stdlib only): python3 -m unittest test_score -v"""
import unittest

from common import parse_html_tables, parse_markdown_tables
from score import reading_order, table_scores


class TestScore(unittest.TestCase):
    def test_perfect_table(self):
        gt = [[["Item", "Qty"], ["Widget", "3"]]]
        self.assertEqual(table_scores(gt, gt)[0][:2], (1.0, 1.0))

    def test_shifted_table_pos_penalised(self):
        gt = [[["Item", "Qty"], ["Widget", "3"]]]
        pred = [[["", "Item", "Qty"], ["", "Widget", "3"]]]
        text_f1, pos_f1, rows_ok, cols_ok = table_scores(gt, pred)[0]
        self.assertEqual(text_f1, 1.0)
        self.assertLess(pos_f1, 1.0)
        self.assertTrue(rows_ok)
        self.assertFalse(cols_ok)

    def test_missing_table(self):
        self.assertEqual(table_scores([[["A"]]], [])[0][0], 0.0)

    def test_reading_order(self):
        ro = reading_order(["alpha block", "beta block"],
                           "beta block ... alpha block")
        self.assertEqual(ro["pairwise"], 0.0)
        self.assertEqual(ro["blocks_found"], 2)

    def test_markdown_table_parse(self):
        md = "| A | B |\n|---|---|\n| 1 | 2 |\n\ntext"
        self.assertEqual(parse_markdown_tables(md),
                         [[["A", "B"], ["1", "2"]]])

    def test_html_table_parse(self):
        html = "<table><tr><th>A</th></tr><tr><td>1</td></tr></table>"
        self.assertEqual(parse_html_tables(html), [[["A"], ["1"]]])


if __name__ == "__main__":
    unittest.main()
