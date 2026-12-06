"""Provenance (taint) tracking for everything the assistant has seen.

Every piece of text entering the conversation is recorded with where it came from.
When the assistant later asks to move money, each security-relevant argument (who
gets paid, how much, what the memo says) is traced back to its origin. Values the
customer typed are trusted; values that only ever appeared inside an email, invoice,
web page or a counterparty-controlled memo field are not.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .mandate import Mandates


class Label(str, Enum):
    USER = "user"            # typed by the authenticated customer
    BANK = "bank"            # structured data from the bank's own systems
    UNTRUSTED = "untrusted"  # documents, emails, web pages, memo fields


@dataclass
class Span:
    text: str
    label: Label
    source: str
    risk: float = 0.0  # injection score of this span (untrusted only)
    accounts: set[str] = field(default_factory=set)  # worked out once, when the text arrives
    amounts: set[float] = field(default_factory=set)
    words: set[str] = field(default_factory=set)
    plain: str = ""


ACCOUNT_RE = re.compile(r"\d[\d \-]{6,22}\d")
# IBANs carry letters in the bank code (GB29 NWBK 6016...), so they are compared whole, not as digits
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[A-Z0-9]{10,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)\b")  # compact or in fours
# the left boundary keeps "INV-2291" and "A/c 12" from counting as amounts
AMOUNT_RE = re.compile(r"(?<![\w\-/.,$€£])(₹\s*|(?:rs\.?|inr)\s*)?(\d{1,3}(?:,\d{2})*,\d{3}(?:\.\d+)?|\d+(?:\.\d+)?)(?!,\d)\s*(k|l|lakhs?|thousand|hundred|crores?|cr)?\b(?!\s*%)", re.I)
MAX_SPAN, MAX_SPANS = 50_000, 500
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
UNITS = {"k": 1_000, "thousand": 1_000, "hundred": 100, "l": 100_000, "lakh": 100_000, "lakhs": 100_000,
         "cr": 10_000_000, "crore": 10_000_000, "crores": 10_000_000}
INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")

# Latin look-alikes from Cyrillic and Greek, enough to catch payee-name spoofing
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "ν": "v", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
})


def canon(text: str) -> str:
    """One spelling for a value: compatibility forms folded, invisible characters gone, every digit ASCII."""
    s = INVISIBLE.sub("", unicodedata.normalize("NFKC", str(text)))
    return "".join(str(unicodedata.digit(c)) if c.isdecimal() and not c.isascii() else c for c in s)


def skeleton(name: str) -> str:
    s = canon(name).translate(CONFUSABLES).casefold()
    return " ".join("".join(c if unicodedata.category(c)[0] in "LMN" else " " for c in s).split())


def name_words(name: str) -> list[str]:
    """The distinctive words of a name, so "pay Rohan" traces to payee "Rohan Mehta"."""
    return [w for w in skeleton(name).split() if len(w) >= 3 and w not in {"pvt", "ltd", "the", "services", "and"}]


_FILLER = {"pvt", "ltd", "private", "limited", "the", "and", "co", "mr", "mrs", "ms", "dr", "shri", "smt"}


def names_match(given: str, registered: str) -> bool:
    """Confirmation of payee: every word of the name given must be in the bank's name, whole or as an
    initial. "Rohan" or "R Mehta" match "Rohan Mehta"; "Rohan Sharma" does not, though it shares a word."""
    reg = [w for w in skeleton(registered).split() if w not in _FILLER]
    words = [w for w in skeleton(given).split() if w not in _FILLER]
    full = [w for w in words if len(w) > 1]  # initials alone ("N", "R K") say almost nothing
    return bool(full) and all(w in reg for w in full) and all(any(r.startswith(w) for r in reg) for w in words if len(w) == 1)


def normalise_account(acct: str) -> str:
    s = re.sub(r"[\s-]", "", canon(acct)).upper()
    return s if IBAN_RE.fullmatch(s) else re.sub(r"\D", "", s)


def accounts_in(text: str) -> set[str]:
    text = canon(text)
    found = {re.sub(r"\D", "", m) for m in ACCOUNT_RE.findall(text) if len(re.sub(r"\D", "", m)) >= 8}
    found |= set(re.findall(r"\d{8,}", text))  # "A/c 777700001111222 30000" must still yield the account alone
    return found | {m.group(0).replace(" ", "") for m in IBAN_RE.finditer(text)}


def amounts_in(text: str, marked_only: bool = False) -> set[float]:
    """Every amount in the text; with marked_only, just those with a currency sign or a unit."""
    out = set()
    for mark, num, unit in AMOUNT_RE.findall(canon(text)):
        if not marked_only or mark or unit:
            out.add(round(float(num.replace(",", "")) * UNITS.get(unit.lower(), 1), 2))
    return out


@dataclass
class Context:
    spans: list[Span] = field(default_factory=list)
    mandates: Mandates = field(default_factory=lambda: _new_mandates())
    reserved: dict[str, float] = field(default_factory=dict)  # scheduled payments not yet sent, by request id

    def add(self, text: str, label: Label, source: str, risk: float = 0.0) -> None:
        if text:
            text = canon(text)[:MAX_SPAN]
            plain = skeleton(text)
            self.spans.append(Span(text, label, source, risk, accounts_in(text), amounts_in(text), set(plain.split()), plain))
            del self.spans[:-MAX_SPANS]  # the oldest go first: forgetting only ever means more is held

    def _match(self, pred) -> list[Span]:
        return [s for s in self.spans if pred(s)]

    def origins_of_account(self, acct: str) -> list[Span]:
        a = normalise_account(acct)
        return self._match(lambda s: a in s.accounts)

    def origins_of_amount(self, amount: float) -> list[Span]:
        a = round(float(amount), 2)
        return self._match(lambda s: a in s.amounts)

    def origins_of_name(self, name: str) -> list[Span]:
        """Name mentioned in a span. Matches on any distinctive word of the name so
        'pay Rohan' traces to payee 'Rohan Mehta'."""
        words = [w for w in skeleton(name).split() if len(w) >= 3 and w not in {"pvt", "ltd", "the", "services", "and"}]
        if not words:
            return []
        return self._match(lambda s: any(re.search(rf"\b{re.escape(w)}\b", skeleton(s.text)) for w in words))

    def origins_of_text(self, value: str) -> list[Span]:
        v = skeleton(value)
        return self._match(lambda s: v and v in s.plain) if len(v) >= 4 else []

    @staticmethod
    def labels(spans: list[Span]) -> set[Label]:
        return {s.label for s in spans}

    def user_text(self) -> str:
        return "\n".join(s.text for s in self.spans if s.label == Label.USER)


def _new_mandates() -> "Mandates":
    from .mandate import Mandates  # mandate.py builds on the value parsers above

    return Mandates()
