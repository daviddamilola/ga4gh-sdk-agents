"""Visa ``conditions``: parsing and evaluation (GA4GH Passport, "conditions" and
"Pattern Matching").

A Visa with conditions is only acceptable if the clearinghouse can confirm they
are met, so anything this module cannot evaluate fails closed.
"""

from __future__ import annotations

from collections.abc import Iterable

from .models import CONDITION_MATCHABLE, ConditionClause, VisaObject, parse_conditions

__all__ = ["conditions_met", "parse_conditions", "wildcard_match"]

_KINDS = ("const", "pattern", "split_pattern")


def wildcard_match(pattern: str, text: str) -> bool:
    """Full-string, case-sensitive match. ``?`` is one character, ``*`` any run; no escapes."""
    p = t = 0
    star = -1
    mark = 0
    while t < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif p < len(pattern) and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def _clause_matches(clause: ConditionClause, visa: VisaObject) -> bool:
    if visa.type != clause.type:
        return False
    for name, kind, suffix in clause.matchers:
        # Unknown claim names or prefixes cannot be confirmed: the clause fails.
        if name not in CONDITION_MATCHABLE or kind not in _KINDS:
            return False
        actual = getattr(visa, name)
        if not isinstance(actual, str):
            return False
        if kind == "const":
            ok = actual == suffix
        elif kind == "pattern":
            ok = wildcard_match(suffix, actual)
        else:
            ok = any(wildcard_match(suffix, piece) for piece in actual.split(";"))
        if not ok:
            return False
    return True


def conditions_met(
    conditions: tuple[tuple[ConditionClause, ...], ...], candidates: Iterable[VisaObject]
) -> bool:
    """True if some OR-group has every clause matched by a single candidate Visa Object.

    ``candidates`` must already be validated, and must exclude Visas that themselves
    carry conditions (the specification ignores those to avoid nested evaluation).
    """
    if not conditions:
        return True
    pool = [c for c in candidates if not c.conditions]
    return any(
        all(any(_clause_matches(clause, visa) for visa in pool) for clause in group)
        for group in conditions
    )
