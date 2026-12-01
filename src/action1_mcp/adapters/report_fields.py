"""Bound nested report cells before rendering them as JSON text."""

import json
from itertools import islice

from pydantic import JsonValue

MAX_NESTED_DEPTH = 3
MAX_NESTED_NODES = 50
MAX_NESTED_MEMBERS = 20
MAX_NESTED_TEXT = 200


class _JsonBudget:
    def __init__(self) -> None:
        self.remaining = MAX_NESTED_NODES
        self.partial = False

    def convert(self, value: JsonValue, depth: int) -> JsonValue:
        if self.remaining == 0:
            self.partial = True
            return None
        self.remaining -= 1
        if isinstance(value, str):
            self.partial = self.partial or len(value) > MAX_NESTED_TEXT
            return value[:MAX_NESTED_TEXT]
        if isinstance(value, int | float | bool) or value is None:
            return value
        if depth >= MAX_NESTED_DEPTH:
            self.partial = True
            return None
        if isinstance(value, list):
            self.partial = self.partial or len(value) > MAX_NESTED_MEMBERS
            return [self.convert(item, depth + 1) for item in islice(value, MAX_NESTED_MEMBERS)]
        self.partial = self.partial or len(value) > MAX_NESTED_MEMBERS
        result: dict[str, JsonValue] = {}
        for key, item in islice(value.items(), MAX_NESTED_MEMBERS):
            bounded_key = key[:MAX_NESTED_TEXT]
            self.partial = self.partial or len(key) > len(bounded_key)
            if bounded_key in result:
                self.partial = True
                continue
            result[bounded_key] = self.convert(item, depth + 1)
        return result


def bounded_report_json(value: JsonValue, *, max_chars: int) -> tuple[str, bool]:
    """Return valid JSON text within the cell limit, with explicit loss evidence."""
    budget = _JsonBudget()
    bounded = budget.convert(value, 0)
    encoded = json.dumps(bounded, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(encoded) > max_chars:
        return '"<nested value omitted: output limit>"', True
    return encoded, budget.partial
