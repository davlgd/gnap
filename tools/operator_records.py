"""Read bounded redacted operator records without reflecting their contents."""

import json
import math


MAX_RECORD_BYTES = 262_144
MAX_RECORD_DEPTH = 32


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def finite_number(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("invalid number")
    return number


def check_depth(value):
    pending = [(value, 1)]
    while pending:
        container, depth = pending.pop()
        if depth > MAX_RECORD_DEPTH:
            raise ValueError("record nesting limit")
        children = container.values() if isinstance(container, dict) else container
        pending.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


def decode(raw):
    """Require one strict UTF-8 JSON object. Raw data stays out of errors."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_RECORD_BYTES:
        raise ValueError("invalid record size")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                           parse_float=finite_number, parse_constant=finite_number)
        if isinstance(value, dict):
            check_depth(value)
        # Also refuse escaped unpaired surrogates, including those in field names.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise ValueError("invalid JSON record") from None
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def encode(value):
    """Stable bytes for the examples. The reviewer hashes operator files as supplied."""
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=False) + "\n").encode()
