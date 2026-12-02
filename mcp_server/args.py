"""Argument checks shared by the MCP tools: the id patterns, BadArgument, and plain conversions.

Every tool argument passes through one of these before anything reaches the engine. The patterns
use `[0-9]`, not `\\d` (which also matches other scripts' digits), and number text is matched against
an ASCII pattern before it is converted, for the same reason: `float("١٢")` is 12.0.
"""
from __future__ import annotations

import math
import re

CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
CWE = re.compile(r"^CWE-[0-9]{1,5}$")
TECHNIQUE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
CONTROL = re.compile(r"^[a-z]{2}-[0-9]{1,2}(\.[0-9]{1,2})?$")
ASSET = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
# type, then the name: printable ASCII that occurs in package names and percent-encoding; no space,
# control character, quote, backslash or backtick, and no version (@), qualifier (?) or subpath (#)
PURL = re.compile(r"^pkg:[a-z0-9.+-]+/[A-Za-z0-9._~%/:+!*(),;=$&-]{1,200}$")
VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,99}$")     # npm, PyPI, crates, Go, Maven, Debian epochs

WHOLE_TEXT = re.compile(r"[+-]?[0-9]{1,18}")
NUMBER_TEXT = re.compile(r"[+-]?([0-9]{1,18}(\.[0-9]{0,18})?|\.[0-9]{1,18})([eE][+-]?[0-9]{1,3})?")


class BadArgument(ValueError):
    pass


def check(value, pattern: re.Pattern, what: str, example: str, case: str | None = None) -> str:
    """Validate an argument; None, numbers and other non-strings get the same plain refusal as a bad string."""
    if not isinstance(value, str):
        raise BadArgument(f"{what} must look like {example}; got {value!r}")
    v = value.strip()
    v = v.upper() if case == "upper" else v.lower() if case == "lower" else v
    if not pattern.fullmatch(v):
        raise BadArgument(f"{what} must look like {example}; got {value!r}")
    return v


def number(value, what: str, whole: bool, lo: float, hi: float) -> int | float:
    """`value` as a number in lo..hi (a whole one if `whole`), given as a number (not a bool) or as its text.

    Whole-number text is read with int(), so long digit strings keep every digit; other text must look
    like a decimal number. NaN, infinities, anything out of range and anything else is a plain BadArgument.
    """
    kind = "a whole number" if whole else "a number"
    bad = BadArgument(f"{what} must be {kind} from {lo:g} to {hi:g}; got {value!r}")
    if isinstance(value, bool):
        raise bad
    if isinstance(value, str):
        text = value.strip()
        if whole and WHOLE_TEXT.fullmatch(text):
            value = int(text)
        elif not whole and NUMBER_TEXT.fullmatch(text):
            value = float(text)                         # at most ~1e1000 by the pattern: inf, refused below
        else:
            raise bad
    if isinstance(value, float):
        if not math.isfinite(value) or (whole and not value.is_integer()):
            raise bad
        if whole:
            value = int(value)
    elif not isinstance(value, int):
        raise bad
    if not lo <= value <= hi:                          # int against float compares exactly, without overflow
        raise bad
    return value


def as_int(value, what: str, lo: int, hi: int) -> int:
    return number(value, what, True, lo, hi)


def as_float(value, what: str, lo: float, hi: float) -> float:
    return float(number(value, what, False, lo, hi))   # within lo..hi, so float() cannot overflow


def as_flag(value, what: str) -> bool:
    """True/False, or the strings "true"/"false"; bool("false") would be True, so nothing else is guessed."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    raise BadArgument(f"{what} must be true or false; got {value!r}")
