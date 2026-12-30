"""Seeded, bounded random-input helpers for the fuzz tests (no new dependencies).

FUZZ_ITERATIONS (default 200) bounds every fuzz loop; FUZZ_SEED (default
20261230) seeds it. Every failure message carries the seed and the iteration so
a failure reproduces with ``FUZZ_SEED=<seed> pytest -k <test>``.
"""
from __future__ import annotations

import os
import random
import string

ITERATIONS = max(1, int(os.environ.get("FUZZ_ITERATIONS", "200")))
SEED = int(os.environ.get("FUZZ_SEED", "20261230"))


def rng(salt: str) -> random.Random:
    """A PRNG per test: the same seed gives each test its own stable stream."""
    return random.Random(f"{SEED}:{salt}")


def where(salt: str, i: int, value) -> str:
    v = repr(value)
    if len(v) > 300:
        v = v[:300] + f"... ({len(v)} chars)"
    return f"FUZZ_SEED={SEED} test={salt} iteration={i} input={v}"


# Deliberately out-of-range values, mixed into every target.
HUGE_INTS = [2 ** 63, 2 ** 64, -(2 ** 63) - 1, 10 ** 30]
BAD_NUMBERS = [-1, 0, -0.0, float("nan"), float("inf"), float("-inf"), 1e308, -1e308, 5e-324]
BAD_STRINGS = [
    "", " ", "\x00", "a\x00b", "x" * 100_000, "\ud800", "a\udfffb", "../../etc/passwd",
    "/etc/passwd", "%2e%2e%2f%2e%2e", "..\\..\\win.ini", "‮evil", "ａdmin",
    "аdmin",  # Cyrillic а homoglyph
    "﻿", "\x01\x1f\x7f", "<![CDATA[x]]>", "<x>&amp;</x>", "]]>", "&lol;", "'\"",
    "*)(uid=*", "null", "None", "NaN", "Infinity", "-1", "18446744073709551616",
]


def deep(n: int):
    v = "leaf"
    for _ in range(n):
        v = {"k": [v]}
    return v


WRONG_TYPES = [None, [], ["a"], {}, {"a": 1}, True, False, 0, 1.5, deep(60)]


def junk(r: random.Random):
    """Any value: an out-of-range one about half the time, otherwise random."""
    pick = r.random()
    if pick < 0.2:
        return r.choice(BAD_STRINGS)
    if pick < 0.35:
        return r.choice(HUGE_INTS + BAD_NUMBERS)
    if pick < 0.5:
        return r.choice(WRONG_TYPES)
    if pick < 0.7:
        return "".join(r.choice(string.printable) for _ in range(r.randint(0, 40)))
    if pick < 0.85:
        return r.randint(-(2 ** 40), 2 ** 40)
    return "".join(chr(r.randint(0x20, 0x2FFF)) for _ in range(r.randint(1, 20)))


def json_safe(value) -> bool:
    """True if ``value`` can travel as strict JSON text (lone surrogates and
    non-finite floats cannot be sent by the test client)."""
    import json
    try:
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
        return True
    except (ValueError, UnicodeEncodeError, RecursionError):
        return False
