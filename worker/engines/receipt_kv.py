"""Receipt key-value extraction with arithmetic validation (U2.4).

Locked invariant (maintainer default-lock, Plan v3): ``wrong_confident == 0``.
A receipt is only emitted confidently (no review routing) when the
total and date are unambiguous, their OCR line scores clear the floor,
and the arithmetic identity reconciles (line items + tax == total, or
the Japanese tax-inclusive form items == total with the consumption
tax embedded at 8%/10%). Any doubt -- ambiguous/missing total or date,
missing items/tax so arithmetic cannot be checked, cash/change
disagreement, low field score -- routes to review with a named reason
instead of emitting a confident field.

English receipts are locked ``en_kv_always_review: true`` until the
U2.0c supplementary gate passes: they always carry the
``en_kv_unpromoted`` review reason. The English item/merchant
line-joining tuned for that gate is implemented here anyway (split
label/amount boxes, description/amount split across two boxes,
two-line merchant headers) so U2.0c measures the real extractor.

Card digits are masked everywhere this module emits text: merchant,
line-item descriptions, and the payment hint (``card:****`` only --
no last-4 echo). ``mask_card_digits`` is also applied by the op to
sidecars and the grafted text layer lines.

Input lines are dicts ``{text, score, page?, bbox?}`` in reading
order. Output is a plain dict; ``fields`` matches the frozen
``ExtractedReceiptFields`` schema shape.
"""

from __future__ import annotations

import datetime
import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any

# Frozen on tune (U0.4/U2.0b): below this OCR line score a field is
# review-routed rather than emitted confidently.
FIELD_SCORE_FLOOR = 0.80

# maintainer lock: English KV always reviews until U2.0c passes. Flipping this
# requires the U2.0c gate, not a code preference.
EN_KV_ALWAYS_REVIEW = True

_DATE_YMD_RE = re.compile(r"((?:19|20)\d{2})[-/.年](\d{1,2})[-/.月](\d{1,2})日?")
_DATE_REIWA_RE = re.compile(r"令和\s*(\d{1,2})\s*年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日")
_DATE_AMBIG_RE = re.compile(r"\b(\d{1,2})[-/](\d{1,2})[-/]((?:19|20)\d{2})\b")
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "sept": 9, "oct": 10, "nov": 11,
    "dec": 12,
}
_DATE_EN_RE = re.compile(
    r"\b(?:(\d{1,2})\s*)?(jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)"
    r"[a-z]*\.?\s*(\d{1,2})?,?\s*((?:19|20)\d{2})\b",
    re.IGNORECASE,
)
# Trailing amount: optional sign/parens, thousands separators, optional
# decimal part, optional currency marker on either side. A bare percent
# is not an amount (handled by caller).
# Multiword currency names join with \s* (round 5): OCR routinely
# drops the space, so poundssterling / NewTaiwandollars /
# UnitedStatesdollars / BritishPounds parse exactly like their
# spaced forms, in amount parsing and in currency evidence below.
_CURRENCY_WORD = (
    r"(?i:EUROS?|YUAN|RENMINBI|YEN|"
    r"(?:BRITISH\s*)?POUNDS?(?:\s*STERLING)?|STERLING|"
    r"(?:HK|HONG\s*KONG|TAIWAN|NEW\s*TAIWAN|US|U\.S\.|"
    r"UNITED\s*STATES|NT)?\s*DOLLARS?)"
)
_AMOUNT_RE = re.compile(
    r"(?P<neg>-|\()?\s*(?:HK\$|NT\$|US\$|[$¥￥€£₩₹฿]|(?i:JPY|CNY|USD|RMB|HKD|TWD|EUR|GBP|AUD|CAD|SGD|KRW|INR|CHF)|"
    + _CURRENCY_WORD + r")?\s*"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)"
    r"\s*(?:(?i:JPY|CNY|USD|RMB|HKD|TWD|EUR|GBP|AUD|CAD|SGD|KRW|INR|CHF)|円|港元|港幣|港币|台幣|臺幣|新台幣|新臺幣|人民币|人民幣|元|ドル|ユーロ|ポンド|"
    + _CURRENCY_WORD + r")?\s*(?(neg)\))?\s*$"
)
_NUMBER_ONLY_RE = re.compile(
    r"^\s*(?:HK\$|NT\$|US\$|[$¥￥€£₩₹฿]|(?i:JPY|CNY|USD|RMB|HKD|TWD|EUR|GBP|AUD|CAD|SGD|KRW|INR|CHF)|"
    + _CURRENCY_WORD + r")?\s*"
    r"-?\d[\d,]*(?:\.\d{1,2})?\s*"
    r"(?:(?i:JPY|CNY|USD|RMB|HKD|TWD|EUR|GBP|AUD|CAD|SGD|KRW|INR|CHF)|円|港元|港幣|港币|台幣|臺幣|新台幣|新臺幣|人民币|人民幣|元|ドル|ユーロ|ポンド|"
    + _CURRENCY_WORD + r")?\s*$"
)
_QTY_RE = re.compile(
    r"^(?P<desc>.+?)\s+(?P<qty>\d+(?:\.\d+)?)\s*(?:x|×|@)\s*"
    r"(?:[$¥￥€£])?\s*(?P<unit>[\d,]+(?:\.\d{1,2})?)\s+"
    r"(?:[$¥￥€£])?\s*(?P<amt>[\d,]+(?:\.\d{1,2})?)\s*$",
    re.IGNORECASE,
)
# Card-like sequences (B2, round 3): principled separator grammar,
# not an enumerated separator list. A separator is ANY run of
# characters that are neither decimal digits nor letters (Unicode
# punctuation / symbol / space / mark / format / control categories:
# fullwidth －．／, ~ = ― ● ∙, ---, long spaced runs, ZWJ/WJ/BOM,
# #@+^&([?!"`$%<>{} and every other such character), plus the
# mask-placeholder letters x/X/o/O intermixed in the run. Letters
# (Latin other than x/o, kana, han, ...) break a candidate, so
# labeled totals/dates survive. A maximal candidate with >= 12
# digits masks in ANY grouping (4-4-4-4, 6-6-4, 8-8, digit-spaced,
# contiguous); a candidate with >= 8 digits containing or flanked
# by a mask-placeholder run (*, ●, xx, oo, ...) also masks, so a
# partial-mask display never echoes 8 digits. Letter adjacency does
# not save it: "VISA4242..." and "...4242USD" mask. Last-4 tail
# forms in card context (brand / "ending in" / masked prefix) also
# mask. No last-4 is ever echoed.
#
# Survivors: labeled totals/dates (letters break the candidate),
# proper money amounts (thousands separators and/or a 1-2 digit
# decimal part, e.g. "1,234,567,890.12"), date[/time] forms
# including timezone suffixes, TEL-labeled phone numbers
# (<= 15 digits), and short order numbers (< 12 digits). Accepted
# privacy-safe overmasking: a bare 12+ digit order/tracking/barcode
# number, an unlabeled column of amounts whose joined digits reach
# 12, numbers joined across punctuation, and *-multiplication
# joining to 8+ digits mask like a PAN; that review-routes the
# receipt instead of leaking a possible PAN. Residual: a PAN
# formatted exactly as a money amount, a valid date+amount, or a
# TEL-labeled phone number is treated as that form.
_MONEY_RE = re.compile(
    r"\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?"
    r"|\d{1,3}(?:\.\d{3})+(?:,\d{1,2})?"
    r"|\d{1,3}(?:'\d{3})+(?:\.\d{1,2})?"
    r"|\d+\.\d{1,2}|\d+,\d{1,2}"
    r"|\d{1,3}(?:[ \u00a0]\d{3})+[.,]\d{1,2}"
    # A column of decimal amounts joined across split lines.
    r"|\d+\.\d{2}(?:[ \u00a0]\d+\.\d{2})+"
)
_DATE_CANDIDATE_RE = re.compile(
    r"(?:(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])"
    r"|(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])[-/.](?:19|20)\d{2})"
    r"(?:[ \u00a0](?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,6})?)?"
    r"(?:[+-](?:[01]\d|2[0-3]):?[0-5]\d)?)?"
    # Trailing decimal amounts (split-line amount column) and/or
    # one integer amount after the date are not a PAN grouping.
    r"(?:[ \u00a0/|]\d{1,6}\.\d{1,2})*(?:[ \u00a0/|]\d{1,6})?"
)
_DATETIME_CANDIDATE_RE = re.compile(
    # Compact PDF/XMP datetime: D:20261226025114+00'00 (the
    # candidate includes the timezone digits since + and ' are
    # separators under the round-3 grammar).
    r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"(?:[01]\d|2[0-3])[0-5]\d[0-5]\d"
    r"(?:[+-]\d{2}'?\d{2}'?)?"
    # Time with fractional seconds: 02:51:14.580223 (XMP dates).
    r"|(?:[01]?\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?"
    r"(?:[+-](?:[01]\d|2[0-3]):?[0-5]\d)?"
    # Compact date followed by amount groups (regrafted numeric
    # fragments of a CJK receipt: 20261226 500 500 1000 ...).
    r"|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"(?:[ \u00a0/|]\d{1,6}(?:\.\d{1,2})?)+"
)
# Separator-normalized forms: every separator run collapsed to one
# space, so a date/total joined by arbitrary punctuation
# ("1100 (2026-12-26", "2026/12/26 / 1100") still parses as
# amount+date / date+amount instead of masking.
_NORM_DATE_RE = re.compile(
    r"(?:19|20)\d{2} (?:0?[1-9]|1[0-2]) (?:0?[1-9]|[12]\d|3[01])"
    r"(?: (?:[01]?\d|2[0-3]) [0-5]\d(?: [0-5]\d)?)?"
    r"(?: \d{1,6}(?: \d{1,2})?)?"
)
_NORM_AMOUNT_DATE_RE = re.compile(
    r"\d{1,7}(?: \d{1,2})? (?:19|20)\d{2} "
    r"(?:0?[1-9]|1[0-2]) (?:0?[1-9]|[12]\d|3[01])"
)
_NORM_MONEY_RE = re.compile(r"\d{1,3}(?: \d{3})+(?: \d{1,2})?")
# TEL/PHONE must be a word of its own: HOTEL/INTEL contain TEL but
# are not phone labels, so a 12+ digit run after them still masks.
# Digit adjacency is allowed (TEL03-..., PHONE090...).
_TEL_PREFIX_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z])(?:TELEPHONE|TEL|PHONE)(?![A-Za-z])"
    r"|電話(?:番号)?|电话(?:号码)?|☎|📞)"
    r"[^0-9A-Za-z]{0,4}\+?$"
)
# Round 4: a placeholder flank is a repeated separator run of ANY
# glyph (####, ----, ····, ...., ____, ****, ●●●●, spaced - - -)
# or a placeholder-letter run (xx, oo), NFKC-normalized first so
# fullwidth ＊＊＊＊/ＸＸＸＸ count too, separated from the digits by
# a separator-only gap of up to 32 characters (wider flank window;
# any intervening letter breaks the flank).
# Round 5: a SINGLE mask glyph/letter (*, ●, •, x, o) or a MIXED
# mask run (*●, ●•, x*, *x, xo, *●•xo, spaced or not) is also a
# flank, on either side of an >= 8-digit candidate -- before this
# "* 4242 4242" masked only the first group via the tail pattern
# and echoed the last 4, and "4242 4242 *" did not mask at all.
# A letter-starting run must not be word-internal ("box 4242 4242"
# is not a placeholder), and a letter-ending suffix run must not
# run into a word ("4242 4242 xylophone"); a glyph run followed
# by a letter ("4242 4242 ****USD") still counts. Between the
# flank and the digits a short filler window is allowed --
# separator-only up to 32 chars, or one/two short filler words
# ("**** no. 4242 4242", "4242 4242 no. ****", "**** card
# number 4242 4242"); any other intervening letter breaks it.
_PLACEHOLDER_RUN = (
    r"(?:(?P<rep>[^\dA-Za-z\s])(?:[ \t]*(?P=rep))+"
    r"|[*●•∙](?:[ \t]*[*●•∙xXoO])*"
    r"|(?<![A-Za-z])[xXoO](?:[ \t]*[*●•∙xXoO])*)"
)
_PLACEHOLDER_GLYPH_RUN = (
    r"(?:(?P<rep2>[^\dA-Za-z\s])(?:[ \t]*(?P=rep2))+"
    r"|[*●•∙](?:[ \t]*[*●•∙])*)"
)
_PLACEHOLDER_GAP = (
    r"(?:[^0-9A-Za-z]{0,32}"
    r"|[^0-9A-Za-z]{0,8}"
    r"(?:(?i:no\.?|number|num\.?|ending|ends|with|in|card)"
    r"[^0-9A-Za-z]{0,8}){1,2})"
)
_PLACEHOLDER_FLANK_RE = re.compile(
    _PLACEHOLDER_RUN + _PLACEHOLDER_GAP + r"$"
)
_PLACEHOLDER_SUFFIX_RE = re.compile(
    r"^" + _PLACEHOLDER_GAP
    + r"(?:" + _PLACEHOLDER_RUN + r"(?![A-Za-z])"
    + r"|" + _PLACEHOLDER_GLYPH_RUN + r")"
)


def _is_money_or_date(candidate: str) -> bool:
    """Proper amount / date[-time] candidates are not PANs."""
    normalized = unicodedata.normalize("NFKC", candidate)
    ascii_digits = "".join(
        str(unicodedata.decimal(ch)) if ch.isdecimal() else ch
        for ch in normalized
    )
    if (
        _MONEY_RE.fullmatch(ascii_digits)
        or _DATE_CANDIDATE_RE.fullmatch(ascii_digits)
        or _DATETIME_CANDIDATE_RE.fullmatch(ascii_digits)
    ):
        return True
    collapsed = re.sub(r"[^\d]+", " ", ascii_digits).strip()
    return bool(
        _NORM_DATE_RE.fullmatch(collapsed)
        or _NORM_AMOUNT_DATE_RE.fullmatch(collapsed)
        or _NORM_MONEY_RE.fullmatch(collapsed)
    )


def _is_card_separator(ch: str) -> bool:
    """Any non-digit, non-letter character, plus x/X/o/O.
    NFKC-normalized first so fullwidth Ｘ/Ｏ are placeholder
    letters and fullwidth ＊/－/． are separators, while a
    fullwidth letter (Ａ) still breaks a candidate."""
    normalized = unicodedata.normalize("NFKC", ch)
    if normalized and all(c in "xXoO" for c in normalized):
        return True
    if ch.isdecimal() or any(c.isdecimal() for c in normalized):
        return False
    return not any(
        unicodedata.category(c).startswith("L") for c in normalized
    )


def _pan_spans(text: str) -> list[tuple[int, int]]:
    """Maximal digit-group candidates with >= 12 digits (B2), plus
    >= 8-digit candidates containing/flanked by a mask-placeholder
    run (partial-mask display)."""
    spans: list[tuple[int, int]] = []
    i, n = 0, len(text)
    while i < n:
        if not text[i].isdecimal():
            i += 1
            continue
        start = i
        digits = 0
        separators: list[str] = []
        while i < n:
            while i < n and text[i].isdecimal():
                digits += 1
                i += 1
            # Separator run of any length/composition, consumed
            # only when a digit follows it.
            j = i
            while j < n and _is_card_separator(text[j]):
                j += 1
            if j > i and j < n and text[j].isdecimal():
                separators.append(text[i:j])
                i = j
                continue
            break
        if digits < 8 or _is_money_or_date(text[start:i]):
            continue
        if digits >= 12:
            # TEL-labeled phone numbers (E.164 <= 15 digits) are
            # not PANs; an unlabeled 12+ digit run still masks.
            if digits <= 15 and _TEL_PREFIX_RE.search(
                text[max(0, start - 24):start]
            ):
                continue
            spans.append((start, i))
            continue
        # Internal placeholder: a separator run containing a
        # repeated non-whitespace separator glyph (####, ----,
        # ····, ...., ____ between digit groups) or a single/mixed
        # mask char (*, ●, •, x, o -- round 5, so "4242x4242"
        # masks whole instead of the tail pattern masking only
        # the second group and echoing the first; a 4x4-digit
        # multiplication joining to 8 digits is accepted
        # privacy-safe overmasking, like *-multiplication).
        # Whitespace repeats (double-space amount columns) do
        # not count.
        def _sep_placeholder(sep: str) -> bool:
            normalized = unicodedata.normalize("NFKC", sep)
            if any(ch in "*●•∙xXoO" for ch in normalized):
                return True
            counts: dict[str, int] = {}
            for ch in normalized:
                if ch.isspace() or ch.isdecimal():
                    continue
                if unicodedata.category(ch).startswith("L"):
                    continue
                counts[ch] = counts.get(ch, 0) + 1
                if counts[ch] >= 2:
                    return True
            return False

        placeholder = (
            any(_sep_placeholder(sep) for sep in separators)
            or _PLACEHOLDER_FLANK_RE.search(
                unicodedata.normalize(
                    "NFKC", text[max(0, start - 64):start]
                )
            )
            or _PLACEHOLDER_SUFFIX_RE.search(
                unicodedata.normalize("NFKC", text[i:i + 64])
            )
        )
        if placeholder:
            spans.append((start, i))
    return spans


_CARD_BRAND = (
    r"(?:VISA|MASTERCARD|MASTER\s*CARD|AMEX|AMERICAN\s+EXPRESS|"
    r"DISCOVER|JCB|DINERS(?:\s+CLUB)?|UNIONPAY|CREDIT\s*CARD|"
    r"DEBIT\s*CARD|CARD|\u4fe1\u7528\u5361|\u94f6\u884c\u5361|"
    r"\u30ab\u30fc\u30c9)"
)
# Brand / card-label followed (through filler only, never through
# other words like TOTAL) by a 4-digit tail: "VISA 4242",
# "VISA4242" (adjacent, round 2), "VISA ending in 9876",
# "CARD **** 4242", "card number: 4242". The tail may itself be
# grouped ("42 42") and may carry an adjacent suffix ("4242USD"):
# the lookahead only refuses a further digit, never a letter.
_TAIL_DIGITS = r"(?:\d{4}(?:[^0-9A-Za-z]\d{4})?|\d{2}[^0-9A-Za-z]\d{2})(?!\d)"
_CARD_BRAND_TAIL_RE = re.compile(
    r"(?i)\b" + _CARD_BRAND +
    r"(?![A-Za-z])(?:[^0-9A-Za-z]|ending|ends|with|in|no\.?|number|num|"
    r"\u5c3e\u53f7|\u672b\u5c3e){0,24}?" + _TAIL_DIGITS
)
_CARD_ENDING_TAIL_RE = re.compile(
    r"(?i)\b(?:ending(?:\s*in)?|ends\s*with|"
    r"last\s*(?:4|four)(?:\s*digits?)?)(?![A-Za-z])"
    r"[^0-9A-Za-z]{0,6}(?:\d{3,4}|\d{2}[^0-9A-Za-z]\d{2})(?!\d)"
)
_CARD_CJK_TAIL_RE = re.compile(
    r"(?:\u5c3e\u53f7|\u672b\u5c3e|\u5361\u53f7|"
    r"\u4e0b\s*4\s*\u6841|\u672b\s*4\s*\u6841|"
    r"\u30ab\u30fc\u30c9\u756a\u53f7)[^0-9]{0,6}"
    r"(?:\d{3,4}|\d{2}[^0-9A-Za-z]\d{2})(?!\d)"
)
# Masked-prefix tails: "**** 4242", "xx4242", "x4242", "*4242".
# A single x/* needs exactly 4 digits so quantities ("2x500", where
# the x has no word boundary anyway) and prices survive.
# Repeated placeholder runs of #/_/· (#### 4242) count as tails;
# repeated -/. do not (dotted/dashed leaders before a total are
# ordinary receipt typography: "TOTAL .... 1100" must survive),
# though they do flank-mask an >= 8-digit candidate above.
# Round 5: single/mixed mask runs (*●, ●•, *x, x*, xo, ●o) count
# on BOTH sides ("*x4242", "4242 *", "4242 ●", "4242 xo"), a
# letter-starting run must not be word-internal ("box 4242" is
# not a tail), and the short filler window applies here too so
# "**** no. 4242" / "4242 no. ****" never echo the last 4.
_MASK_TAIL_SINGLE = r"(?:[*＊●•∙]|(?<![A-Za-z])[xXoOＸｘＯｏ])"
_MASK_TAIL_RUN2 = (
    r"(?:[*＊●•∙#_·]{2,}"
    r"|" + _MASK_TAIL_SINGLE
    + r"(?:[ \t]*[*＊●•∙xXoOＸｘＯｏ])+[ \t]*)"
)
# A run containing a mask GLYPH (*, ●, #, ...) is unambiguous
# partial-mask typography and may precede a 2-4 digit tail. A
# pure-LETTER run (xx, oo, xo) is ambiguous with OCR tofu/words
# -- U2.0c tune: a CJK merchant rendered in a Latin font OCRs as
# "Oo000", which the 2-4 digit letter-run tail masked, forcing
# the PDF/A derivative rebuild on a clean receipt. Pure-letter
# runs therefore need an exactly-4 tail, like a single mask char
# ("xx4242" still masks; "Oo000" survives). An >= 8-digit
# candidate flanked by a letter run still masks above.
_MASK_TAIL_RUN2_GLYPH = (
    r"(?:[*＊●•∙#_·]{2,}"
    # Glyph-first mixed run (*x, ●o): >= 2 mask chars total.
    r"|[*＊●•∙](?:[ \t]*[*＊●•∙xXoOＸｘＯｏ])+[ \t]*"
    # Letter-first mixed run (x*, xo*): a glyph must appear.
    r"|(?<![A-Za-z])[xXoOＸｘＯｏ]"
    + r"(?:[ \t]*[*＊●•∙xXoOＸｘＯｏ])*[ \t]*[*＊●•∙]"
    + r"(?:[ \t]*[*＊●•∙xXoOＸｘＯｏ])*[ \t]*)"
)
_MASK_TAIL_RUN2_LETTER = (
    r"(?:(?<![A-Za-z])[xXoOＸｘＯｏ]"
    r"(?:[ \t]*[xXoOＸｘＯｏ])+[ \t]*)"
)
_MASK_TAIL_RUN = r"(?:" + _MASK_TAIL_RUN2 + r"|" + _MASK_TAIL_SINGLE + r")"
_CARD_TAIL_RE = re.compile(
    # A repeated/mixed glyph run may precede a 2-4 digit tail; a
    # single mask char or pure-letter run needs exactly 4
    # (grouped 2+2 counts).
    _MASK_TAIL_RUN2_GLYPH + _PLACEHOLDER_GAP
    + r"(?:\d{2,4}|\d{2}[^0-9A-Za-z]\d{2})(?!\d)"
    + r"|(?:" + _MASK_TAIL_RUN2_LETTER + r"|" + _MASK_TAIL_SINGLE
    + r")" + _PLACEHOLDER_GAP
    + r"(?:\d{4}|\d{2}[^0-9A-Za-z]\d{2})(?!\d)"
    # Trailing placeholder: "4242 ****" echoes a card group.
    + r"|\d{4}" + _PLACEHOLDER_GAP + _MASK_TAIL_RUN
    + r"(?![0-9A-Za-z])"
)
_CARD_TAIL_PATTERNS = (
    _CARD_BRAND_TAIL_RE, _CARD_ENDING_TAIL_RE,
    _CARD_CJK_TAIL_RE, _CARD_TAIL_RE,
)

_TOTAL_LABELS = (
    "合計金額", "お会計", "請求金額", "支払金額", "合計", "总计", "總計",
    "应付金额", "應付金額", "实付金额", "實付金額",
    "合计", "總金額", "总金额", "應付", "应付", "實付", "实付",
)
_SUBTOTAL_LABELS = ("小計", "小计")
_TAX_LABELS = (
    "内消費税", "内消費稅", "消費税等", "消費税", "消費稅", "税额", "稅額", "税金", "稅金",
)


def _latin_label_re(*labels: str, plural: bool = False) -> re.Pattern:
    """Latin label on a compacted (space-removed, upper-cased)
    line. Digit adjacency is allowed on both sides (TOTAL550,
    550TOTAL, TAX50) and a plural suffix where named (TAXES,
    TOTALS, SUBTOTALS); letter adjacency is not, so TAXI,
    TOTALCARE and PRIVATE (contains VAT) are not labels. Because
    the line is compacted first, spaced labels (T A X, A M O U N T
    D U E) classify exactly like their unspaced forms."""
    suffix = r"(?:ES|S)?" if plural else ""
    return re.compile(
        r"(?<![A-Z])(?:" + "|".join(labels) + r")" + suffix
        + r"(?![A-Z])"
    )


# One classification table for Latin labels: the KV extractor
# (_label_kind) and the B1 language evidence (_script_evidence)
# both derive from it, so a label form the extractor would read
# as total/tax/subtotal can never slip past the en/review route
# (round 4: digit-adjacent, plural, spaced, VAT, AMOUNT DUE).
_LATIN_KIND_RES = (
    ("subtotal", _latin_label_re("SUBTOTAL", plural=True)),
    ("change", _latin_label_re("CHANGE")),
    ("cash", _latin_label_re("AMOUNTTENDERED", "TENDERED", "CASH")),
    ("total", _latin_label_re(
        "GRANDTOTAL", "TOTALDUE", "AMOUNTDUE", "BALANCEDUE",
        "TOTAL", plural=True,
    )),
    ("tax", _latin_label_re("SALESTAX", "TAX", "VAT", "GST",
                            plural=True)),
    ("payment", _latin_label_re("CREDITCARD", "PAYMENT")),
)


def _latin_label_kind(compact_upper: str) -> str | None:
    for kind, pattern in _LATIN_KIND_RES:
        if pattern.search(compact_upper):
            return kind
    return None
_TAX_RATE_BASE_RE = re.compile(r"(8|10)\s*%\s*(?:対象|対象額|課税)")
_TAX_RATE_AMOUNT_RE = re.compile(r"(8|10)\s*%\s*(?:消費税|消費稅|税額|稅額|税|稅)")
_CASH_LABELS = ("お預かり", "お預り", "預り金", "现金", "現金")
_CHANGE_LABELS = ("お釣り", "おつり", "找零", "找錢")
_PAYMENT_LABELS = (
    "クレジット", "カード", "信用卡", "VISA",
    "MASTERCARD", "AMEX", "支払方法", "付款方式",
)
_HEADER_NOISE = (
    "RECEIPT", "INVOICE", "領収書", "レシート", "收据", "收據", "发票",
    "發票", "電話", "电话", "電話番号", "FAX", "WWW.", "HTTP",
    "THANKYOU", "ありがとう", "謝謝", "谢谢",
)
_SLOGAN_HINTS = (
    "THANK", "WELCOME", "FRESH", "BEST", "QUALITY", "SINCE",
    "ありがとう", "いらっしゃい", "ようこそ", "谢谢", "謝謝", "欢迎",
    "歡迎", "お買い上げ", "またのご来店",
)
_ADDRESS_HINTS = (
    "STREET", "ST.", "AVE", "AVENUE", "ROAD", "RD.", "BLVD", "DRIVE",
    "DR.", "LANE", "LN.", "SUITE", "STE.", "丁目", "番地", "号", "號",
    "路", "街", "区", "區",
)


def _card_match_spans(text: str) -> list[tuple[int, int]]:
    """Validated card-pattern spans in ``text`` (all B2 forms)."""
    spans: list[tuple[int, int]] = list(_pan_spans(text))
    for pattern in _CARD_TAIL_PATTERNS:
        spans.extend(m.span() for m in pattern.finditer(text))
    # Merge overlapping spans (brand tail overlapping its PAN, e.g.
    # "VISA4242 4242 ..." spans the brand+first group and the PAN).
    spans.sort()
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def has_card_digits(text: str) -> bool:
    return bool(text) and bool(_card_match_spans(text))


def mask_card_digits(text: str) -> str:
    """Mask card-like digit runs; never echo any card digits."""
    if not text:
        return text
    spans = _card_match_spans(text)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    for start, end in spans:
        out.append(text[pos:start])
        out.append("****")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def mask_card_lines(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mask card digits per line AND across split lines (B2).

    A PAN or tail split across consecutive lines ("4242 4242" /
    "4242 4242", "VISA ending in" / "9876") is detected on the
    space-joined text and masked in every line it spans, preserving
    line count/order/bboxes.
    """
    masked = []
    for line in lines:
        copy = dict(line)
        copy["text"] = mask_card_digits(str(line.get("text", "")))
        masked.append(copy)
    texts = [str(ln["text"]) for ln in masked]
    joined = " ".join(texts)
    offsets: list[int] = []
    pos = 0
    for text in texts:
        offsets.append(pos)
        pos += len(text) + 1
    # Apply right-to-left so earlier offsets stay valid per line.
    for start, end in reversed(_card_match_spans(joined)):
        for idx in range(len(texts) - 1, -1, -1):
            text = texts[idx]
            line_start = offsets[idx]
            line_end = line_start + len(text)
            seg_start = max(start, line_start)
            seg_end = min(end, line_end)
            if seg_start < seg_end:
                rel_s = seg_start - line_start
                rel_e = seg_end - line_start
                texts[idx] = text[:rel_s] + "****" + text[rel_e:]
    for idx, line in enumerate(masked):
        line["text"] = texts[idx]
    return masked


def normalize_language(language: str | None) -> str:
    """ja-JP -> ja, zh-Hant -> zh, jpn -> ja, eng -> en, else auto."""
    if not language:
        return "auto"
    primary = re.split(r"[-_]", str(language).strip().lower())[0]
    aliases = {"jpn": "ja", "eng": "en", "chi": "zh", "zho": "zh"}
    primary = aliases.get(primary, primary)
    return primary if primary in ("ja", "zh", "en", "auto") else "auto"


_LATIN_LABEL_RE = re.compile(
    r"(?<![A-Za-z])(?:TOTAL|SUBTOTAL|TAX|CASH|CHANGE|RECEIPT)"
    r"(?:ES|S)?(?![A-Za-z])",
    re.IGNORECASE,
)
# B1 round 3/4: a Latin total/tax/subtotal label forces en/review
# regardless of CJK footer volume or currency presence. Round 4:
# the evidence is derived from the same compacted classification
# table the extractor uses (_latin_label_kind over _compact), so
# digit-adjacent (TOTAL550), plural (TAXES/TOTALS), spaced
# (T A X) and VAT/AMOUNT DUE forms all count.
# Simplified-Chinese-specific receipt labels: these character forms
# do not occur in Japanese, so their presence is decisive zh
# evidence even when the caller asserted ja.
_ZH_SIMPLIFIED_LABELS = (
    "总计", "小计", "税额", "应付", "实付", "现金", "找零", "收据",
    "发票", "人民币", "金额", "优惠", "折扣", "会员", "电话",
    "价钱", "单价", "数量", "营业", "欢迎", "顾客", "订单",
    "账单", "结账", "扫码", "条码", "统一编号", "电话号码",
)
# Traditional-Chinese-specific labels, incl. 稅金/優惠/會員
# (Japanese writes 消費税/特典/会員; simplified 税金/优惠/会员).
_ZH_TRADITIONAL_LABELS = (
    "總計", "稅額", "消費稅", "稅金", "應付", "實付", "找錢",
    "收據", "發票", "人民幣", "優惠", "會員", "價錢", "單價",
    "數量", "營業", "歡迎", "顧客", "訂單", "帳單", "結帳",
    "掃碼", "條碼", "統一編號", "港幣", "臺幣", "新台幣",
    "新臺幣",
)
# General traditional/simplified distinguishing characters: forms
# modern Japanese shinjitai does not use (traditional 稅總應實錢
# vs Japanese 税総応実銭; simplified 总计额应实 vs Japanese
# 総計額応実). A kyujitai merchant name routing to zh/review is
# the safe direction; the reverse would emit confident JPY.
_ZH_TRADITIONAL_CHARS = (
    "稅總應實錢據發惠會這裡國關點麼與歡邊醫釋錄鐵閱隨險隱靜"
    "體髮鬥鹽麥齊齒龍龜鄉遲價單賣數營條碼號臺灣廣廳曆歷歸殘"
    "氣濟澤濕燈爭牆獎獨獸獻產畫當盜盡眾礦禮稱穩竊簽籌籃經綜"
    "綠縣縱繪繼續纖們區樓權觀覽覺觸說證譽變讓豐贊賬賴贏"
)
_ZH_SIMPLIFIED_CHARS = (
    "总计额应实现币发话优员这门开关时么为东车马龙凤书长乐爱"
    "欢边医释录铁阅随险隐静体斗盐麦齐齿龟乡迟价单卖数营账结"
    "扫码维编楼权观览觉触说证誉变让丰赞赢厂厅历归残气汉济泽"
    "湿灯争墙奖独兽献产画当盗尽众矿礼称稳窃简签筹篮经综绿县"
    "纵绘继续纤们广湾认让议讯记讲论设访评识诈诉诊词译试诗诚"
    "诞诛询该详语误诱说请诸诺读课谁调谈谊谋谍谎谐谓谕谢谣"
    "谦谨谱纠红纤约级纪纬纯纱纲纳纵纷纸纹纺纽线练组细织终"
    "绍绑绒绕绘给络绝绞统绢绣继绩绪续绳绵绷绸综绽绿缀缆"
    "缓缕编缘缚缝缠缩缴买读语谁谢谈请"
)
# Japanese-specific han forms (shinjitai 消費税, 税込/税抜, 円,
# 領収書) that neither simplified nor traditional Chinese uses.
_JA_HAN_LABELS = (
    "消費税", "税込", "税抜", "税別", "内税", "外税", "領収書",
    "本体価格",
)
# Currency evidence (B1 round 3): symbol/code/word markers mapped
# to ISO codes, plus two ambiguous markers -- bare $ (USD assumed
# only for en) and ¥ (JPY-or-CNY, consistent only with ja/zh).
# Evidence inconsistent with the detected/asserted language's
# currency (ja=JPY, zh=CNY, en=USD) review-forces regardless of
# label language: a ja-label receipt in HK$/€/£/USD, a zh-label
# receipt in 円/JPY, an en-label receipt in ¥/HK$/NT$ never emits
# a confident currency.
# ISO codes count digit-adjacent on either side (550USD, USD550,
# 合計550EUR): the boundary is letter-only, not \b (a digit is a
# word character, so \bJPY\b missed both forms). Currency words
# count too (euros, yuan, HK/Taiwan/US dollars, pounds, yen), and
# multiword names join with \s* (round 5): poundssterling,
# NewTaiwandollars, UnitedStatesdollars and BritishPounds are
# evidence exactly like their spaced forms, kana footer or not.
def _iso(code: str) -> str:
    return r"(?<![A-Za-z])" + code + r"(?![A-Za-z])"


_CURRENCY_PATTERNS = (
    ("HKD", r"HK\$|港元|港幣|港币|" + _iso("HKD")
     + r"|(?<![A-Za-z])(?:HK|HONG\s*KONG)\s*DOLLARS?(?![A-Za-z])"),
    ("TWD", r"NT\$|新台幣|新臺幣|台幣|臺幣|" + _iso("TWD")
     + r"|(?<![A-Za-z])(?:NEW\s*)?TAIWAN\s*DOLLARS?(?![A-Za-z])"
     + r"|(?<![A-Za-z])NT\s*DOLLARS?(?![A-Za-z])"),
    ("USD", r"US\$|美元|ドル|" + _iso("USD")
     + r"|(?<![A-Za-z])(?:US|U\.S\.|UNITED\s*STATES)"
       r"\s*DOLLARS?(?![A-Za-z])"),
    ("EUR", r"€|ユーロ|" + _iso("EUR")
     + r"|(?<![A-Za-z])EUROS?(?![A-Za-z])"),
    ("GBP", r"£|ポンド|" + _iso("GBP")
     + r"|(?<![A-Za-z])(?:BRITISH\s*)?POUNDS?"
       r"(?:\s*STERLING)?(?![A-Za-z])"
     + r"|(?<![A-Za-z])STERLING(?![A-Za-z])"),
    ("JPY", r"\d\s*円|円\s*\d|" + _iso("JPY")
     + r"|(?<![A-Za-z])YEN(?![A-Za-z])"),
    ("CNY", r"人民币|人民幣|" + _iso("CNY") + r"|" + _iso("RMB")
     + r"|(?<![A-Za-z])(?:YUAN|RENMINBI)(?![A-Za-z])"
     + r"|\d\s*(?<![港台臺])元|(?<![港台臺])元\s*\d"),
    ("AUD", r"A\$|" + _iso("AUD")),
    ("CAD", r"C\$|" + _iso("CAD")),
    ("SGD", r"S\$|" + _iso("SGD")),
    ("NZD", r"NZ\$|" + _iso("NZD")),
    ("KRW", r"₩|" + _iso("KRW")),
    ("INR", r"₹|" + _iso("INR")),
    ("THB", r"฿|" + _iso("THB")),
    ("CHF", _iso("CHF")),
)
_CURRENCY_RES = tuple(
    (code, re.compile(pattern, re.IGNORECASE))
    for code, pattern in _CURRENCY_PATTERNS
)
_BARE_DOLLAR_RE = re.compile(r"(?<![A-Za-z])\$")
_LANGUAGE_CURRENCIES = {
    "ja": frozenset({"JPY", "YEN_YUAN"}),
    "zh": frozenset({"CNY", "YEN_YUAN"}),
    "en": frozenset({"USD", "BARE_DOLLAR"}),
}


def _currency_codes(blob: str) -> frozenset:
    """Currency evidence codes in NFKC-normalized text."""
    codes = {
        code for code, pattern in _CURRENCY_RES if pattern.search(blob)
    }
    if _BARE_DOLLAR_RE.search(blob) or re.search(
        r"(?<![A-Za-z])DOLLARS?(?![A-Za-z])", blob, re.IGNORECASE
    ):
        codes.add("BARE_DOLLAR")
    if "¥" in blob:
        codes.add("YEN_YUAN")
    return frozenset(codes)


def _currency_mismatch(codes: frozenset, lang: str) -> bool:
    """Evidence inconsistent with ``lang``'s currency, or multiple
    specific currencies at once, review-forces."""
    if not codes:
        return False
    specific = codes - {"BARE_DOLLAR", "YEN_YUAN"}
    if len(specific) > 1:
        return True
    consistent = _LANGUAGE_CURRENCIES.get(lang, frozenset())
    return bool(codes - consistent)


def _script_evidence(lines: list[dict[str, Any]]) -> dict[str, Any]:
    """Decisive script/currency evidence for B1 routing."""
    blob = unicodedata.normalize(
        "NFKC", " ".join(str(line.get("text", "")) for line in lines)
    )
    latin, kana, han = script_counts(lines)
    codes = _currency_codes(blob)
    zh_simplified = any(s in blob for s in _ZH_SIMPLIFIED_LABELS) or any(
        ch in blob for ch in _ZH_SIMPLIFIED_CHARS
    )
    zh_traditional = any(
        s in blob for s in _ZH_TRADITIONAL_LABELS
    ) or any(ch in blob for ch in _ZH_TRADITIONAL_CHARS)
    ja_han = any(s in blob for s in _JA_HAN_LABELS) or "JPY" in codes
    # A distinguishing currency marker is decisive only han-only
    # (元 in a kana receipt is ordinary Japanese vocabulary).
    # CNY/HKD/TWD markers route han-only receipts to zh (the
    # currency mismatch then review-forces HKD/TWD under zh=CNY).
    zh_currency = kana == 0 and bool(codes & {"CNY", "HKD", "TWD"})
    return {
        "en_strong": any(
            _latin_label_kind(
                _compact(str(line.get("text", ""))).upper()
            ) in ("total", "tax", "subtotal")
            for line in lines
        ),
        "zh_simplified": zh_simplified,
        "zh_traditional": zh_traditional,
        "zh_currency": zh_currency,
        "ja_han": ja_han,
        "currency_codes": codes,
        # Han-only with no decisive ja/zh label form and no
        # distinguishing currency marker: ja vs zh, and therefore
        # the currency, is genuinely ambiguous and must review
        # rather than emit confident JPY/CNY. A bare ¥ does not
        # distinguish (JPY-or-CNY), so it leaves the ambiguity in
        # place for both asserted-ja and auto (round 4; round 3
        # let any currency code, including ¥, clear it).
        "han_only_ambiguous": bool(
            kana == 0
            and han >= 2
            and not zh_simplified
            and not zh_traditional
            and not ja_han
            and codes <= {"YEN_YUAN"}
        ),
    }


def script_counts(lines: list[dict[str, Any]]) -> tuple[int, int, int]:
    """(latin, kana, han) letter counts over all lines."""
    kana = han = latin = 0
    for line in lines:
        for ch in str(line.get("text", "")):
            if "\u3040" <= ch <= "\u30ff":
                kana += 1
            elif "\u4e00" <= ch <= "\u9fff":
                han += 1
            elif ch.isascii() and ch.isalpha():
                latin += 1
    return latin, kana, han


def detect_language(lines: list[dict[str, Any]]) -> str:
    """Script-dominance language guess (B1).

    A stray CJK merchant/footer on an English receipt (北京餐厅,
    ラーメン, ありがとう) must not flip it to confident zh/ja and
    bypass ``en_kv_always_review``: ja/zh require CJK script to
    dominate Latin letters, and a Latin label set (TOTAL/TAX/
    SUBTOTAL/...) with Latin dominance forces ``en``. Round 2: a
    Latin total/tax label plus a dollar amount forces ``en``
    regardless of CJK footer volume, and simplified/traditional
    Chinese-specific labels are decisive ``zh`` even against a
    kana footer or a caller assertion of ja. Misreading a sparse
    ja/zh receipt as ``en`` only review-routes it (safe); the
    reverse would emit a confident field (unsafe).
    """
    latin, kana, han = script_counts(lines)
    cjk = kana + han
    blob = " ".join(str(line.get("text", "")) for line in lines)
    evidence = _script_evidence(lines)
    if evidence["en_strong"]:
        return "en"
    if latin and latin >= cjk:
        return "en"
    if _LATIN_LABEL_RE.search(blob) and latin >= max(4, cjk // 2):
        return "en"
    if (
        evidence["zh_simplified"]
        or evidence["zh_traditional"]
        or evidence["zh_currency"]
    ):
        return "zh"
    if kana >= 2 and cjk > latin:
        return "ja"
    if evidence["ja_han"] and cjk > latin:
        return "ja"
    if han >= 2 and cjk > latin:
        return "zh"
    if kana and cjk > latin:
        return "ja"
    if latin:
        return "en"
    return "auto"


def _compact(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", "", text).replace("，", ",").replace("．", ".")


def _amount(text: str) -> Decimal | None:
    if text.endswith("%"):
        return None
    m = _AMOUNT_RE.search(text)
    if not m:
        return None
    try:
        value = Decimal(m.group("num").replace(",", ""))
    except InvalidOperation:
        return None
    if m.group("neg"):
        value = -value
    return value


def _label_kind(compact_upper: str) -> str | None:
    """Classify a compacted, upper-cased line by its label. Subtotal is
    checked before total (SUBTOTAL contains TOTAL); tax-rate/taxable
    base lines are not tax amounts."""
    # 税抜/税別/本体価格 totals are ex-tax amounts: classifying them
    # as the (tax-inclusive) total would emit a wrong confident
    # total. 税込 totals stay "total".
    if any(mark in compact_upper for mark in ("税抜", "税別", "本体価格")):
        return "subtotal"
    latin_kind = _latin_label_kind(compact_upper)
    if latin_kind == "subtotal" or any(
        label in compact_upper for label in _SUBTOTAL_LABELS
    ):
        return "subtotal"
    if latin_kind == "change" or any(
        label in compact_upper for label in _CHANGE_LABELS
    ):
        return "change"
    if latin_kind == "cash" or any(
        label in compact_upper for label in _CASH_LABELS
    ):
        return "cash"
    if latin_kind == "total" or any(
        label in compact_upper for label in _TOTAL_LABELS
    ):
        return "total"
    if _TAX_RATE_BASE_RE.search(compact_upper):
        return "tax_base"
    if (
        "TAXABLE" in compact_upper
        or "TAXRATE" in compact_upper
        or "税率" in compact_upper
    ):
        return "other"
    if latin_kind == "tax" or any(
        label in compact_upper for label in _TAX_LABELS
    ):
        return "tax"
    if latin_kind == "payment" or any(
        label in compact_upper for label in _PAYMENT_LABELS
    ):
        return "payment"
    return None


def _join_split_lines(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Join split boxes (tune-validated line-joining):

    - label-only line + following number-only line (``TOTAL`` /
      ``10,394`` in two boxes, same row or stacked);
    - item description line with no amount + following amount-only
      line (the English layout that made heldout_v2 ``ocr_en`` route
      50/50 ``items_missing``: description and price in separate
      boxes). Only joined when the description is not a header/date/
      address line, so merchant headers are never swallowed as items.

    The joined score is the weaker of the two, so a low-confidence
    half still review-routes the field.
    """
    joined: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        compact = _compact(str(line.get("text", "")))
        kind = _label_kind(compact.upper())
        if i + 1 < len(lines) and _amount(compact) is None:
            nxt = lines[i + 1]
            nxt_compact = _compact(str(nxt.get("text", "")))
            if _NUMBER_ONLY_RE.match(nxt_compact):
                is_label = kind in ("total", "tax", "subtotal", "cash", "change")
                is_item_desc = (
                    kind is None
                    and len(compact) >= 2
                    and re.search(r"[A-Za-z\u3040-\u30ff\u4e00-\u9fff]", compact)
                    and not _is_header_noise(compact)
                    and not _parse_dates(compact)[0]
                )
                if is_label or is_item_desc:
                    merged = dict(line)
                    merged["text"] = (
                        str(line.get("text", "")).strip()
                        + " "
                        + str(nxt.get("text", "")).strip()
                    )
                    merged["score"] = min(
                        float(line.get("score", 0.0)),
                        float(nxt.get("score", 0.0)),
                    )
                    merged["joined"] = True
                    joined.append(merged)
                    i += 2
                    continue
        joined.append(line)
        i += 1
    return joined


def _is_header_noise(compact: str) -> bool:
    upper = compact.upper()
    # TEL as its own word only: HOTEL/INTEL are merchant names.
    if re.search(r"(?<![A-Z])TEL(?![A-Z])", upper):
        return True
    if any(noise in upper for noise in _HEADER_NOISE):
        return True
    if any(hint in upper for hint in _ADDRESS_HINTS) and re.search(r"\d", compact):
        return True
    return False


def _parse_dates(compact: str) -> tuple[list[str], bool, bool]:
    """Return (valid ISO dates, saw_invalid, saw_ambiguous) for a line."""
    dates: list[str] = []
    invalid = False
    for m in _DATE_REIWA_RE.finditer(compact):
        try:
            dates.append(
                datetime.date(
                    2018 + int(m.group(1)), int(m.group(2)), int(m.group(3))
                ).isoformat()
            )
        except ValueError:
            invalid = True
    for m in _DATE_YMD_RE.finditer(compact):
        try:
            dates.append(
                datetime.date(
                    int(m.group(1)), int(m.group(2)), int(m.group(3))
                ).isoformat()
            )
        except ValueError:
            invalid = True
    if not dates and not invalid:
        for m in _DATE_EN_RE.finditer(compact):
            day = m.group(1) or m.group(3)
            if not day:
                continue
            try:
                dates.append(
                    datetime.date(
                        int(m.group(4)), _MONTHS[m.group(2).lower()], int(day)
                    ).isoformat()
                )
            except ValueError:
                invalid = True
    ambiguous = False
    if not dates and not invalid:
        for m in _DATE_AMBIG_RE.finditer(compact):
            a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
            try:
                if a > 12 and b <= 12:
                    dates.append(datetime.date(year, b, a).isoformat())
                elif b > 12 and a <= 12:
                    dates.append(datetime.date(year, a, b).isoformat())
                elif a <= 12 and b <= 12:
                    ambiguous = True
                else:
                    invalid = True
            except ValueError:
                invalid = True
    return dates, invalid, ambiguous


def _merchant(lines: list[dict[str, Any]]) -> tuple[str | None, float]:
    """Merchant header with two-line joining.

    Skips receipt/invoice/tel/address/date/amount noise in the first
    lines; joins a following alphabetic continuation line when the
    line after it is address/date/noise (two-line merchant names were
    the other heldout_v2 English miss). Merchant is descriptive, not
    arithmetic-validated, so a wrong guess here never makes a total
    confident -- but a low merchant score still review-routes.
    """
    candidates: list[tuple[int, str, float]] = []
    for idx, line in enumerate(lines[:6]):
        text = str(line.get("text", "")).strip()
        compact = _compact(text)
        if len(compact) < 2:
            continue
        if _is_header_noise(compact):
            continue
        if any(hint in compact.upper() for hint in _SLOGAN_HINTS):
            continue
        if _parse_dates(compact)[0] or _NUMBER_ONLY_RE.match(compact):
            continue
        if _label_kind(compact.upper()) is not None:
            continue
        if not re.search(r"[A-Za-z\u3040-\u30ff\u4e00-\u9fff]", compact):
            continue
        # A line ending in an amount is an item, not a merchant.
        if _amount(compact) is not None and re.search(r"\d\s*$", compact):
            continue
        candidates.append((idx, text, float(line.get("score", 0.0))))
        if len(candidates) >= 2:
            break
    if not candidates:
        return None, 0.0
    idx, text, score = candidates[0]
    if len(candidates) > 1:
        idx2, text2, score2 = candidates[1]
        # Join only an immediately-following continuation line that
        # is not a slogan (exclamation / slogan wording) and is
        # followed by address/date/header context or end-of-header,
        # so a marketing line under the merchant is not glued on.
        compact2 = _compact(text2)
        following = (
            _compact(str(lines[idx2 + 1].get("text", "")))
            if idx2 + 1 < len(lines) else ""
        )
        following_is_context = (
            not following
            or _is_header_noise(following)
            or bool(_parse_dates(following)[0])
            or bool(_NUMBER_ONLY_RE.match(following))
            or _label_kind(following.upper()) is not None
        )
        if (
            idx2 == idx + 1
            and len(compact2) <= 40
            and not compact2.endswith(("!", "！"))
            and not any(h in compact2.upper() for h in _SLOGAN_HINTS)
            and following_is_context
        ):
            return f"{text} {text2}"[:256], min(score, score2)
    return text[:256], score


def _num_out(value: Decimal | None) -> int | float | None:
    if value is None:
        return None
    if value == value.to_integral_value():
        return int(value)
    return float(value.quantize(Decimal("0.01")))


def _currency(lines: list[dict[str, Any]], lang: str) -> str | None:
    """Candidate currency: a single specific evidence code wins
    (even when it mismatches the language -- the mismatch review
    reason is what keeps it from being confident); conflicting
    specific codes emit no currency; bare $ is USD, bare ¥ is
    JPY/CNY by language; otherwise the language default."""
    blob = unicodedata.normalize(
        "NFKC", " ".join(str(line.get("text", "")) for line in lines)
    )
    codes = _currency_codes(blob)
    specific = codes - {"BARE_DOLLAR", "YEN_YUAN"}
    if len(specific) == 1:
        return next(iter(specific))
    if len(specific) > 1:
        return None
    if "BARE_DOLLAR" in codes:
        return "USD"
    if "YEN_YUAN" in codes:
        return "JPY" if lang == "ja" else "CNY" if lang == "zh" else None
    if lang == "ja":
        return "JPY"
    if lang == "zh":
        return "CNY"
    return None


def extract_kv(
    lines: list[dict[str, Any]],
    language: str | None = "auto",
    *,
    en_always_review: bool = EN_KV_ALWAYS_REVIEW,
) -> dict[str, Any]:
    """Extract receipt fields with arithmetic validation.

    Returns ``{fields, review_reasons, needs_review, language,
    arithmetic_ok, total_candidates, date_candidates, scores}``.
    ``fields`` is schema-shaped (``ExtractedReceiptFields``); absent
    fields are omitted, never null. Candidate fields are still
    emitted when review-routed so a reviewer sees what was read --
    ``needs_review`` is what keeps them from being confident.
    """
    requested_lang = normalize_language(language)
    detected_lang = detect_language(lines)
    evidence = _script_evidence(lines)
    # B1: caller assertion is not blindly trusted for KV confidence.
    # A Latin-dominant (or Latin SUBTOTAL/TAX/TOTAL label) receipt
    # asserted
    # as ja/zh is treated as en (en_kv_always_review) plus a
    # script-mismatch review reason; kana/Japanese-han asserted as
    # zh likewise reviews as ja. Round 2: simplified/traditional
    # Chinese-specific labels asserted as ja are zh + mismatch,
    # never confident JPY. Han-only with no decisive label form
    # and no distinguishing currency marker is not a mismatch
    # (kanji-only Japanese exists) but is ambiguous: it reviews
    # below instead of emitting a confident currency.
    zh_decisive = (
        evidence["zh_simplified"]
        or evidence["zh_traditional"]
        or evidence["zh_currency"]
    )
    language_mismatch = (
        (detected_lang == "en" and requested_lang in ("ja", "zh"))
        or (detected_lang == "ja" and requested_lang in ("zh", "en"))
        or (detected_lang == "zh" and requested_lang == "en")
        or (detected_lang == "zh" and requested_lang == "ja"
            and zh_decisive)
    )
    if requested_lang == "auto":
        lang = detected_lang
    elif language_mismatch and requested_lang != "en":
        # Decisive script evidence wins over the assertion (en
        # assertions stay en so en_kv_always_review still applies).
        lang = detected_lang
    else:
        lang = requested_lang
    # B2: mask card digits (incl. split-line forms) before any
    # field extraction so no field can echo a PAN or last-4.
    card_seen = mask_card_lines(lines) != [
        {**ln, "text": str(ln.get("text", ""))} for ln in lines
    ] or any(has_card_digits(str(ln.get("text", ""))) for ln in lines)
    lines = mask_card_lines(lines)
    joined = _join_split_lines(lines)
    merchant, merchant_score = _merchant(joined)

    dates: list[tuple[str, float]] = []
    date_invalid = date_ambiguous = False
    totals: list[tuple[Decimal, float]] = []
    taxes: list[Decimal] = []
    tax_by_rate: dict[int, list[Decimal]] = {8: [], 10: []}
    tax_bases: dict[int, list[Decimal]] = {8: [], 10: []}
    subtotals: list[Decimal] = []
    cash = change = None
    cash_values: list[Decimal] = []
    change_values: list[Decimal] = []
    cash_score = change_score = 0.0
    tax_scores: list[float] = []
    subtotal_scores: list[float] = []
    tax_inclusive: bool | None = None
    subtotal_ex_tax = False
    zh_tax_rates: list[Decimal] = []
    qty_mismatch = False
    items: list[dict[str, Any]] = []
    payment_hint: str | None = "card:****" if card_seen else None

    for line in joined:
        text = str(line.get("text", ""))
        compact = _compact(text)
        if not compact:
            continue
        upper = compact.upper()
        score = float(line.get("score", 0.0))
        found, invalid, ambiguous = _parse_dates(compact)
        date_invalid = date_invalid or invalid
        date_ambiguous = date_ambiguous or ambiguous
        for d in found:
            dates.append((d, score))
        if found or invalid or ambiguous:
            continue
        kind = _label_kind(upper)
        value = _amount(compact)
        if kind == "tax_base":
            m = _TAX_RATE_BASE_RE.search(upper)
            if m and value is not None:
                tax_bases[int(m.group(1))].append(value)
            continue
        if kind == "total":
            if value is not None:
                totals.append((value, score))
            continue
        if kind == "tax":
            if "内" in compact:
                tax_inclusive = True
            elif "外" in compact:
                tax_inclusive = False
            if value is not None:
                tax_scores.append(score)
                m = _TAX_RATE_AMOUNT_RE.search(upper)
                if m:
                    tax_by_rate[int(m.group(1))].append(value)
                else:
                    taxes.append(value)
            continue
        if kind == "subtotal":
            if any(mark in compact for mark in ("税抜", "税別", "本体価格")):
                subtotal_ex_tax = True
            if value is not None:
                subtotals.append(value)
                subtotal_scores.append(score)
            continue
        if kind == "cash":
            if value is not None:
                cash_values.append(value)
                cash = value
                cash_score = (
                    min(cash_score, score) if cash_values[:-1] else score
                )
                if payment_hint is None:
                    payment_hint = "cash"
            continue
        if kind == "change":
            if value is not None:
                change_values.append(value)
                change = value
                change_score = (
                    min(change_score, score) if change_values[:-1] else score
                )
            continue
        if kind == "payment":
            payment_hint = "card:****"
            continue
        if kind == "other":
            if "税率" in compact:
                m = re.search(r"(\d+(?:\.\d+)?)\s*%", compact)
                if m:
                    zh_tax_rates.append(Decimal(m.group(1)))
            continue
        if has_card_digits(text):
            payment_hint = "card:****"
            continue
        if _is_header_noise(compact):
            continue
        # Item line: a name plus a trailing amount. A bare number is
        # not an item (quantity, phone fragment, split total whose
        # label was missed -- all review-worthy, not items).
        qty_match = _QTY_RE.match(unicodedata.normalize("NFKC", text).strip())
        if qty_match:
            try:
                amount = Decimal(qty_match.group("amt").replace(",", ""))
                qty = Decimal(qty_match.group("qty"))
                unit = Decimal(qty_match.group("unit").replace(",", ""))
            except InvalidOperation:
                qty_match = None
            else:
                # M2: qty x unit must reconcile with the line amount.
                if abs(qty * unit - amount) > (
                    Decimal(0)
                    if _integral(qty * unit, amount)
                    else Decimal("0.01")
                ):
                    qty_mismatch = True
                items.append(
                    {
                        "description": mask_card_digits(
                            qty_match.group("desc").strip()
                        )[:256],
                        "quantity": _num_out(qty),
                        "unit_price": _num_out(unit),
                        "amount": _num_out(amount),
                        "_amount_dec": amount,
                        "_score": score,
                    }
                )
                continue
        if value is not None and re.search(
            r"[^\d,.\-]", compact
        ) and not _NUMBER_ONLY_RE.match(compact):
            desc = _AMOUNT_RE.sub("", unicodedata.normalize("NFKC", text)).strip(
                " :："
            )
            if desc and _compact(desc) != _compact(merchant or ""):
                items.append(
                    {
                        "description": mask_card_digits(desc)[:256],
                        "amount": _num_out(value),
                        "_amount_dec": value,
                        "_score": score,
                    }
                )

    review: list[str] = []

    distinct_dates = sorted({d for d, _s in dates})
    date = distinct_dates[0] if len(distinct_dates) == 1 else None
    date_score = max((s for d, s in dates if d == date), default=0.0)
    if date_invalid:
        review.append("date_invalid")
    if date_ambiguous or len(distinct_dates) > 1:
        review.append("date_ambiguous")
    if date is None and not (date_invalid or date_ambiguous):
        review.append("date_missing")
    if date is not None:
        parsed_date = datetime.date.fromisoformat(date)
        if parsed_date < datetime.date(2000, 1, 1) or parsed_date > (
            datetime.date.today() + datetime.timedelta(days=366)
        ):
            review.append("date_out_of_range")
    if language_mismatch:
        review.append("language_script_mismatch")
    if evidence["han_only_ambiguous"] and lang in ("ja", "zh"):
        # Han-only, no decisive ja/zh label form, currency marker
        # absent or a bare ¥: ja/JPY vs zh/CNY cannot be settled.
        review.append("language_script_ambiguous")
    # B1 round 3: currency symbol/code evidence inconsistent with
    # the detected or asserted language's currency review-forces
    # regardless of label language (ja labels + HK$/€/£/$, zh
    # labels + 円/JPY, en labels + ¥/HK$/NT$, ...).
    if _currency_mismatch(evidence["currency_codes"], lang) or (
        requested_lang in ("ja", "zh", "en")
        and _currency_mismatch(
            evidence["currency_codes"], requested_lang
        )
    ):
        review.append("currency_language_mismatch")

    distinct_totals = sorted({v for v, _s in totals})
    total = distinct_totals[0] if len(distinct_totals) == 1 else None
    total_score = max((s for v, s in totals if v == total), default=0.0)
    if len(distinct_totals) > 1:
        review.append("total_ambiguous")
    elif total is None:
        review.append("total_missing")

    # Tax: explicit total-tax line, or the sum of per-rate amounts.
    rate_tax = {
        rate: sorted(set(vals))[0]
        for rate, vals in tax_by_rate.items()
        if len(set(vals)) == 1
    }
    if any(len(set(vals)) > 1 for vals in tax_by_rate.values()):
        review.append("tax_ambiguous")
    distinct_taxes = sorted(set(taxes))
    tax: Decimal | None = None
    if len(distinct_taxes) > 1:
        review.append("tax_ambiguous")
    elif distinct_taxes:
        tax = distinct_taxes[0]
    elif rate_tax:
        tax = sum(rate_tax.values(), Decimal(0))
    if tax is not None and rate_tax and distinct_taxes:
        if abs(sum(rate_tax.values(), Decimal(0)) - tax) > _money_tol(tax):
            review.append("tax_ambiguous")
    if tax is None and total is not None and "tax_ambiguous" not in review:
        # Without a tax line the arithmetic identity cannot be
        # checked; a confident total would rest on the label alone.
        review.append("tax_missing")

    item_sum = (
        sum((it["_amount_dec"] for it in items), Decimal(0)) if items else None
    )
    subtotal = sorted(set(subtotals))[0] if len(set(subtotals)) == 1 else None
    if len(set(subtotals)) > 1:
        review.append("subtotal_ambiguous")
    if (
        subtotal_ex_tax
        and subtotal is not None
        and total is not None
        and tax not in (None, Decimal(0))
        and abs(subtotal - total) <= _money_tol(subtotal, total)
    ):
        # M2 residual: a 税抜 (ex-tax) subtotal equal to the
        # tax-inclusive total means one of the two fields is the
        # wrong amount (the ex-tax figure should be total - tax);
        # never emit either confidently.
        review.append("subtotal_ex_tax_equals_total")
    if subtotal is not None and item_sum is not None:
        tol = _money_tol(subtotal, item_sum)
        # JP tax-inclusive: 小計 may equal items (incl. tax); a
        # 税抜 subtotal equals total - tax. Accept those identities
        # exactly (integer yen: no off-by-one tolerance, M2). A
        # 税抜 subtotal may not use the total identity.
        identities = [item_sum]
        if total is not None and not subtotal_ex_tax:
            identities.append(total)
        if total is not None and subtotal_ex_tax and tax is not None:
            identities.append(total - tax)
        if all(abs(subtotal - ident) > tol for ident in identities):
            review.append("subtotal_mismatch")
    if total is not None and tax is not None and item_sum is None:
        review.append("items_missing")

    arithmetic_ok: bool | None = None
    if total is not None and tax is not None and item_sum is not None:
        arithmetic_ok = _arithmetic_ok(
            lang=lang,
            total=total,
            tax=tax,
            item_sum=item_sum,
            rate_tax=rate_tax,
            tax_bases={
                rate: sorted(set(vals))[0]
                for rate, vals in tax_bases.items()
                if len(set(vals)) == 1
            },
            tax_inclusive=tax_inclusive,
        )
        if not arithmetic_ok:
            review.append("arithmetic_mismatch")

    # M2 residual: per-rate taxable bases must be unambiguous and,
    # when every rate's base is printed, sum to a real identity
    # (item sum / total for inclusive gross bases, total - tax for
    # ex-tax bases). A partial base cannot exceed the total.
    distinct_bases = {
        rate: sorted(set(vals))[0]
        for rate, vals in tax_bases.items()
        if len(set(vals)) == 1
    }
    if any(len(set(vals)) > 1 for vals in tax_bases.values()):
        review.append("tax_base_ambiguous")
    if distinct_bases and total is not None:
        tol = _money_tol(total, *distinct_bases.values())
        if any(base < 0 or base > total + tol
               for base in distinct_bases.values()):
            review.append("tax_base_mismatch")
        elif (
            rate_tax
            and set(distinct_bases) == set(rate_tax)
            and item_sum is not None
            and tax is not None
        ):
            bases_sum = sum(distinct_bases.values(), Decimal(0))
            identities = [item_sum, total, total - tax]
            if all(abs(bases_sum - ident) > tol for ident in identities):
                review.append("tax_base_mismatch")

    # M2 residuals: repeated cash/change with distinct values is
    # ambiguous (never last-wins confident); cash below the total
    # cannot settle it; change with no cash line cannot be checked.
    if len(set(cash_values)) > 1:
        review.append("cash_ambiguous")
    if len(set(change_values)) > 1:
        review.append("change_ambiguous")
    if cash is not None and total is not None:
        if cash < total - _money_tol(cash, total):
            review.append("cash_less_than_total")
    if change is not None and cash is None:
        review.append("change_without_cash")
    if change is not None and change < 0:
        review.append("cash_change_mismatch")
    if cash is not None and change is not None and total is not None:
        if abs((cash - change) - total) > _money_tol(cash, change, total):
            review.append("cash_change_mismatch")
    if qty_mismatch:
        review.append("qty_unit_mismatch")
    # M2 zh tax-rate sanity: VAT-style tax cannot exceed 20% of the
    # ex-tax item sum, and a printed 税率 must reconcile.
    if lang == "zh" and tax is not None and item_sum:
        if tax < 0 or tax > item_sum * Decimal("0.20"):
            review.append("tax_rate_implausible")
        for rate in set(zh_tax_rates):
            expected = item_sum * rate / 100
            if rate > 20 or abs(tax - expected) > max(
                Decimal("0.02"), item_sum * Decimal("0.001")
            ):
                review.append("tax_rate_implausible")
    if tax is not None and total is not None and (tax < 0 or tax > total):
        review.append("tax_rate_implausible")
    if date is not None and date_score < FIELD_SCORE_FLOOR:
        review.append("date_low_score")
    if total is not None and total_score < FIELD_SCORE_FLOOR:
        review.append("total_low_score")
    if merchant is not None and merchant_score < FIELD_SCORE_FLOOR:
        review.append("merchant_low_score")
    if merchant is None:
        review.append("merchant_missing")
    if items and min(it["_score"] for it in items) < FIELD_SCORE_FLOOR:
        review.append("item_low_score")
    # M2: subtotal/tax/cash/change score floors, like total/date.
    if subtotals and min(subtotal_scores) < FIELD_SCORE_FLOOR:
        review.append("subtotal_low_score")
    if tax is not None and tax_scores and min(tax_scores) < FIELD_SCORE_FLOOR:
        review.append("tax_low_score")
    if cash is not None and cash_score < FIELD_SCORE_FLOOR:
        review.append("cash_low_score")
    if change is not None and change_score < FIELD_SCORE_FLOOR:
        review.append("change_low_score")
    if lang == "en" and en_always_review:
        review.append("en_kv_unpromoted")

    fields: dict[str, Any] = {}
    if merchant:
        fields["merchant"] = mask_card_digits(merchant)
    if date:
        fields["date"] = date
    currency = _currency(joined, lang)
    if currency:
        fields["currency"] = currency
    if subtotal is not None:
        fields["subtotal"] = _num_out(subtotal)
    elif item_sum is not None:
        fields["subtotal"] = _num_out(item_sum)
    if tax is not None:
        fields["tax_total"] = _num_out(tax)
    if 8 in rate_tax:
        fields["tax_8_pct"] = _num_out(rate_tax[8])
    if 10 in rate_tax:
        fields["tax_10_pct"] = _num_out(rate_tax[10])
    if total is not None:
        fields["total"] = _num_out(total)
    if arithmetic_ok is not None:
        fields["arithmetic_ok"] = arithmetic_ok
    if payment_hint:
        fields["masked_payment_hint"] = payment_hint
    if items:
        fields["line_items"] = [
            {k: v for k, v in it.items() if not k.startswith("_")}
            for it in items[:200]
        ]

    # Dedupe, preserve order.
    seen: set[str] = set()
    reasons = [r for r in review if not (r in seen or seen.add(r))]
    return {
        "fields": fields,
        "review_reasons": reasons,
        "needs_review": bool(reasons),
        "language": lang,
        "arithmetic_ok": arithmetic_ok,
        "total_candidates": [_num_out(v) for v in distinct_totals],
        "date_candidates": distinct_dates,
        "scores": {
            "merchant": round(merchant_score, 4),
            "date": round(date_score, 4),
            "total": round(total_score, 4),
        },
    }


def _integral(*values: Decimal) -> bool:
    return all(v == v.to_integral_value() for v in values)


def _money_tol(*values: Decimal) -> Decimal:
    """M2 tolerance: exact for integer amounts (yen/yuan -- an
    off-by-one total is a misread, not rounding); one cent for
    decimal amounts (per-line cent rounding)."""
    return Decimal(0) if _integral(*values) else Decimal("0.01")


def _tax_amount_ok(amount: Decimal, expected: Decimal) -> bool:
    """Japanese consumption tax is truncated or rounded to whole
    yen: accept floor(expected) or round-half-up(expected) exactly,
    not any value within one yen of the rounded figure."""
    if not _integral(amount):
        return abs(amount - expected) <= Decimal("0.01")
    floor = int(expected.to_integral_value(rounding="ROUND_FLOOR"))
    rounded = int(
        expected.quantize(Decimal(1), rounding="ROUND_HALF_UP")
    )
    return int(amount) in (floor, rounded)


def _arithmetic_ok(
    *,
    lang: str,
    total: Decimal,
    tax: Decimal,
    item_sum: Decimal,
    rate_tax: dict[int, Decimal],
    tax_bases: dict[int, Decimal],
    tax_inclusive: bool | None = None,
) -> bool:
    """Validate items/tax/total reconciliation (M2, exact integer).

    Identities: tax-exclusive item_sum + tax == total, or Japanese
    tax-inclusive item_sum == total with tax embedded. A printed
    内消費税 (inclusive) / 外消費税 (exclusive) marker pins which
    identity must hold; without a marker either may. Japanese tax
    must additionally be 8%/10% of its base (floor-or-round).
    """
    tol = _money_tol(total, tax, item_sum)
    excl_ok = abs((item_sum + tax) - total) <= tol
    incl_ok = (
        lang == "ja"
        and abs(item_sum - total) <= tol
        and Decimal(0) <= tax <= total
    )
    if tax_inclusive is True:
        excl_ok = False
    elif tax_inclusive is False:
        incl_ok = False
    if not (excl_ok or incl_ok):
        return False
    if lang != "ja":
        return True
    if rate_tax:
        if abs(sum(rate_tax.values(), Decimal(0)) - tax) > tol:
            return False
        return _rate_tax_consistent(
            rate_tax, tax_bases, item_sum, total, incl_ok and not excl_ok
        )
    # Single embedded/exclusive rate: 8% or 10%, floor-or-round.
    if excl_ok and any(
        _tax_amount_ok(tax, item_sum * Decimal(rate) / 100)
        for rate in (8, 10)
    ):
        return True
    if incl_ok and any(
        _tax_amount_ok(tax, total * Decimal(rate) / (100 + rate))
        for rate in (8, 10)
    ):
        return True
    return False


def _rate_tax_consistent(
    rate_tax: dict[int, Decimal],
    tax_bases: dict[int, Decimal],
    item_sum: Decimal,
    total: Decimal,
    inclusive: bool,
) -> bool:
    """Per-rate tax amounts must be plausible for their bases.

    With printed bases each amount must be floor-or-round of
    base*rate (exclusive base) or base*rate/(100+rate) (inclusive
    gross). Without bases -- including BOTH rates present (M2) --
    the bases implied by the tax amounts (interval arithmetic over
    floor-or-round truncation) must sum to the item sum under the
    exclusive identity, or the implied gross amounts must sum to
    the item sum/total under the inclusive identity. A pair of
    per-rate taxes that implies bases nowhere near the items is
    inconsistent, never confident.
    """
    for rate, amount in rate_tax.items():
        base = tax_bases.get(rate)
        if base is not None:
            if not (
                _tax_amount_ok(amount, base * Decimal(rate) / 100)
                or _tax_amount_ok(
                    amount, base * Decimal(rate) / (100 + rate)
                )
            ):
                return False
    if len(tax_bases) >= len(rate_tax):
        return True
    # Interval check for rates without a printed base. Amount a at
    # rate r implies ex-tax base in [(a-0.5)/r, (a+1)/r) under
    # floor-or-round; inclusive gross = base * (1 + r).
    excl_lo = excl_hi = Decimal(0)
    incl_lo = incl_hi = Decimal(0)
    for rate, amount in rate_tax.items():
        r = Decimal(rate) / 100
        if rate in tax_bases:
            base = tax_bases[rate]
            excl_lo += base
            excl_hi += base
            incl_lo += base
            incl_hi += base
            continue
        lo = (amount - Decimal("0.5")) / r
        hi = (amount + 1) / r
        excl_lo += lo
        excl_hi += hi
        incl_lo += lo * (1 + r)
        incl_hi += hi * (1 + r)
    excl_consistent = excl_lo - 1 <= item_sum <= excl_hi + 1
    incl_consistent = (
        incl_lo - 1 <= item_sum <= incl_hi + 1
        or incl_lo - 1 <= total <= incl_hi + 1
    )
    if inclusive:
        return incl_consistent
    return excl_consistent or incl_consistent
