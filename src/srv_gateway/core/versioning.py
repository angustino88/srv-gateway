"""Release versions: ``major.minor.patch`` with an optional ``-suffix``, as the publishing tools write them."""

from __future__ import annotations

import re
from functools import total_ordering

from packaging.version import InvalidVersion
from packaging.version import Version as _Parsed

# Versions become URL path segments and file names, so the character set is strict.
_PATTERN = re.compile(r"(\d{1,9})\.(\d{1,9})\.(\d{1,9})(-[0-9A-Za-z][0-9A-Za-z.\-]{0,63})?")


@total_ordering
class Version:
    __slots__ = ("_parsed", "core", "text")

    def __init__(self, text: str) -> None:
        text = str(text).strip()
        match = _PATTERN.fullmatch(text)
        if match is None or ".." in text:
            raise ValueError(f"invalid version {text[:80]!r}, expected major.minor.patch")
        try:
            self._parsed = _Parsed(text)
        except InvalidVersion as exc:
            raise ValueError(f"invalid version {text[:80]!r}") from exc
        self.text = text
        self.core = (int(match[1]), int(match[2]), int(match[3]))

    @classmethod
    def parse(cls, text: object) -> Version | None:
        """Like the constructor, but ``None`` for anything that is not a version."""
        try:
            return cls(text) if isinstance(text, str) else None
        except ValueError:
            return None

    @property
    def is_prerelease(self) -> bool:
        return self._parsed.is_prerelease

    def __eq__(self, other: object) -> bool:
        return self._parsed == other._parsed if isinstance(other, Version) else NotImplemented

    def __lt__(self, other: Version) -> bool:
        return self._parsed < other._parsed

    def __hash__(self) -> int:
        return hash(self._parsed)

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"Version({self.text!r})"


def update_type(current: Version | None, target: Version | None) -> str | None:
    """Describe the step between two versions with the words the current clients already know."""
    if target is None:
        return None
    if current is None:
        return "new"
    if target == current:
        return "same"
    if target < current:
        return "downgrade"
    for name, new, old in zip(("major", "minor", "patch"), target.core, current.core, strict=True):
        if new != old:
            return name
    return "advance"  # same core version, e.g. 1.2.0-rc1 -> 1.2.0
