"""Exposure, stage 2: how each ecosystem writes and orders its versions.

`key(ecosystem, text)` turns a version into a tuple that sorts in the ecosystem's order.
Two texts are the same version exactly when their keys are equal, so a key also serves as
the identity of a release. Keys of one ecosystem compare only with keys of the same
ecosystem. Anything that is not a version of the ecosystem raises `ValueError`.
"""
from __future__ import annotations

import functools
import json
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                    # characters of a version, any ecosystem

_N = r"(?:0|[1-9][0-9]{0,8})"                   # a number: decimal, <= 9 digits, no leading 0
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_IDENT}(?:\.{_IDENT})*))?"
                   rf"(?:\+{_IDENT}(?:\.{_IDENT})*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                    rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(r"(?:(" + _N + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_DIGITS = re.compile(r"[0-9]+")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_SUFFIX = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _plain(text: str) -> tuple:
    found = _PLAIN.fullmatch(text)
    if not found:
        raise ValueError(text)
    return tuple(int(n) for n in found.groups())


def _wren(text: str) -> tuple:
    """(core, 1, ()) for a release, (core, 0, identifiers) for a pre-release: a release is
    newer; identifiers compare numeric (1, n) above alphanumeric (0, s), and a shorter run
    of equal identifiers is older, which is how tuples compare. Build metadata is dropped."""
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(text)
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return (core, 1, ())
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError(text)          # a numeric identifier must be a number
            identifiers.append((1, int(identifier), ""))
        else:
            identifiers.append((0, 0, identifier))
    return (core, 0, tuple(identifiers))


def _heron(text: str) -> tuple:
    """(epoch, release without trailing zeros, suffix rank, suffix number)."""
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(text)
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()                           # shorter releases read as followed by zeros
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return (int(epoch or 0), tuple(numbers), _SUFFIX[kind], int(number or 0))


def _rank(char: str) -> int:
    """Crane's character order: `~` < end of run < letters < `.` < `+`."""
    if char == "~":
        return -1
    if char == ".":
        return 300
    if char == "+":
        return 301
    return ord(char)                            # letters: 65..122, as strings compare


_END = ((0,), 0)                                # what runs past the end of a part compare as


def _part(text: str) -> tuple:
    runs = [((*map(_rank, letters), 0), int(digits or 0))
            for letters, digits in _RUNS.findall(text) if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if not found or any(len(run) > 9 for run in _DIGITS.findall(text[found.start(2):])):
        raise ValueError(text)
    epoch, upstream, revision = found.groups()
    return (int(epoch or 0), _part(upstream), _part(revision or "0"))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=65536)
def key(ecosystem: str, text: str) -> tuple:
    """The sort key of `text` in `ecosystem`; ValueError when it is not one of its versions."""
    if ecosystem not in _PARSERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _PARSERS[ecosystem](text)


def is_version(ecosystem: str, text) -> bool:
    try:
        key(ecosystem, text)
    except (ValueError, TypeError):
        return False
    return True


def identity(ecosystem: str, text: str) -> str:
    """A text that is equal for two versions exactly when they are the same version: the
    key as canonical JSON, for storage and lookups."""
    return json.dumps(key(ecosystem, text), separators=(",", ":"))


def inside(at: tuple, ranges: list) -> bool:
    """Whether the version with key `at` lies inside any of `ranges` ((low, high) keys,
    None for an open end)."""
    return any((low is None or at >= low) and (high is None or at < high)
               for low, high in ranges)
