from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from bear_blockers.models import Ecosystem

_SEMVER_RE = re.compile(
    r"^[v=]*\s*(?P<major>0|[1-9]\d*)"
    r"(?:\.(?P<minor>0|[1-9]\d*))?"
    r"(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<prerelease>[0-9A-Za-z.-]+))?"
    r"(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)

_PARTIAL_RE = re.compile(
    r"^[v=]*(?P<major>\d+|x|X|\*)"
    r"(?:\.(?P<minor>\d+|x|X|\*))?"
    r"(?:\.(?P<patch>\d+|x|X|\*))?"
    r"(?:-(?P<prerelease>[0-9A-Za-z.-]+))?"
    r"(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)

_COMPARATOR_RE = re.compile(r"^(>=|<=|>|<|=|\^|~)?\s*(.+)$")


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...] = ()

    @classmethod
    def parse(cls, raw: str) -> SemVer | None:
        m = _SEMVER_RE.match(raw.strip())
        if not m:
            return None
        major = int(m.group("major"))
        minor = int(m.group("minor")) if m.group("minor") is not None else 0
        patch = int(m.group("patch")) if m.group("patch") is not None else 0
        pre_raw = m.group("prerelease")
        pre: tuple[int | str, ...] = ()
        if pre_raw:
            parts: list[int | str] = []
            for part in pre_raw.split("."):
                parts.append(int(part) if part.isdigit() else part)
            pre = tuple(parts)
        return cls(major=major, minor=minor, patch=patch, prerelease=pre)

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    def _compare(self, other: SemVer) -> int:
        base_a = (self.major, self.minor, self.patch)
        base_b = (other.major, other.minor, other.patch)
        if base_a != base_b:
            return -1 if base_a < base_b else 1
        if not self.prerelease and not other.prerelease:
            return 0
        if not self.prerelease:
            return 1
        if not other.prerelease:
            return -1
        for a, b in zip(self.prerelease, other.prerelease):
            if a == b:
                continue
            if isinstance(a, int) and isinstance(b, int):
                return -1 if a < b else 1
            if isinstance(a, int):
                return -1
            if isinstance(b, int):
                return 1
            return -1 if a < b else 1
        if len(self.prerelease) == len(other.prerelease):
            return 0
        return -1 if len(self.prerelease) < len(other.prerelease) else 1

    def __lt__(self, other: SemVer) -> bool:
        return self._compare(other) < 0

    def __le__(self, other: SemVer) -> bool:
        return self._compare(other) <= 0

    def __gt__(self, other: SemVer) -> bool:
        return self._compare(other) > 0

    def __ge__(self, other: SemVer) -> bool:
        return self._compare(other) >= 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._compare(other) == 0


def _is_wild(token: str | None) -> bool:
    return token is None or token in ("*", "x", "X")


def _parse_partial(raw: str) -> tuple[int | None, int | None, int | None, tuple[int | str, ...]] | None:
    m = _PARTIAL_RE.match(raw.strip())
    if not m:
        return None
    maj_s, min_s, pat_s, pre_raw = (
        m.group("major"),
        m.group("minor"),
        m.group("patch"),
        m.group("prerelease"),
    )
    maj = None if _is_wild(maj_s) else int(maj_s)
    minor = None if _is_wild(min_s) else int(min_s)
    patch = None if _is_wild(pat_s) else int(pat_s)
    pre: tuple[int | str, ...] = ()
    if pre_raw:
        pre = tuple(int(p) if p.isdigit() else p for p in pre_raw.split("."))
    return maj, minor, patch, pre


def _expand_comparator(token: str) -> list[tuple[str, SemVer]]:
    token = token.strip()
    if not token or token in ("*", "x", "X", "latest"):
        return []

    m = _COMPARATOR_RE.match(token)
    if not m:
        return []
    op = m.group(1) or ""
    ver_str = m.group(2).strip()
    parsed = _parse_partial(ver_str)
    if parsed is None:
        return []
    maj, minor, patch, pre = parsed

    if maj is None:
        return []

    if op == "^":
        low = SemVer(maj, minor or 0, patch or 0, pre)
        if maj > 0:
            high = SemVer(maj + 1, 0, 0)
        elif minor is not None and minor > 0:
            high = SemVer(0, minor + 1, 0)
        elif minor is None:
            high = SemVer(1, 0, 0)
        elif patch is None:
            high = SemVer(0, 1, 0)
        else:
            high = SemVer(0, 0, patch + 1)
        return [(">=", low), ("<", high)]

    if op == "~":
        low = SemVer(maj, minor or 0, patch or 0, pre)
        if minor is None:
            high = SemVer(maj + 1, 0, 0)
        else:
            high = SemVer(maj, minor + 1, 0)
        return [(">=", low), ("<", high)]

    if minor is None:
        if op in ("", "="):
            return [(">=", SemVer(maj, 0, 0)), ("<", SemVer(maj + 1, 0, 0))]
        if op == ">":
            return [(">=", SemVer(maj + 1, 0, 0))]
        if op == ">=":
            return [(">=", SemVer(maj, 0, 0))]
        if op == "<":
            return [("<", SemVer(maj, 0, 0))]
        if op == "<=":
            return [("<", SemVer(maj + 1, 0, 0))]

    if patch is None:
        assert minor is not None
        if op in ("", "="):
            return [(">=", SemVer(maj, minor, 0)), ("<", SemVer(maj, minor + 1, 0))]
        if op == ">":
            return [(">=", SemVer(maj, minor + 1, 0))]
        if op == ">=":
            return [(">=", SemVer(maj, minor, 0))]
        if op == "<":
            return [("<", SemVer(maj, minor, 0))]
        if op == "<=":
            return [("<", SemVer(maj, minor + 1, 0))]

    assert minor is not None and patch is not None
    sv = SemVer(maj, minor, patch, pre)
    return [(op or "=", sv)]


def _expand_branch(branch: str) -> list[tuple[str, SemVer]] | None:
    branch = branch.strip()
    if not branch or branch in ("*", "x", "X", "latest", "workspace:*"):
        return []

    if branch.startswith("npm:"):
        idx = branch.rfind("@")
        if idx > 4:
            branch = branch[idx + 1 :].strip()
        else:
            return []

    if " - " in branch:
        parts = branch.split(" - ", 1)
        low_p = _parse_partial(parts[0].strip())
        high_p = _parse_partial(parts[1].strip())
        if low_p is None or high_p is None or low_p[0] is None or high_p[0] is None:
            return None
        low_sv = SemVer(low_p[0], low_p[1] or 0, low_p[2] or 0, low_p[3])
        if high_p[1] is None:
            return [(">=", low_sv), ("<", SemVer(high_p[0] + 1, 0, 0))]
        if high_p[2] is None:
            return [(">=", low_sv), ("<", SemVer(high_p[0], high_p[1] + 1, 0))]
        return [(">=", low_sv), ("<=", SemVer(high_p[0], high_p[1], high_p[2], high_p[3]))]

    # Collapse spaces after range operators (e.g. ">= 1.2.3" -> ">=1.2.3")
    normalized = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", branch)
    tokens = normalized.split()
    comparators: list[tuple[str, SemVer]] = []
    for tok in tokens:
        expanded = _expand_comparator(tok)
        if not expanded and tok not in ("*", "x", "X", "latest"):
            return None
        comparators.extend(expanded)
    return comparators


def _matches_comparator(ver: SemVer, op: str, bound: SemVer) -> bool:
    if op == "=":
        return ver == bound
    if op == ">=":
        return ver >= bound
    if op == "<=":
        return ver <= bound
    if op == ">":
        return ver > bound
    if op == "<":
        return ver < bound
    return False


def satisfies_npm_range(version: str, constraint: str) -> bool:
    ver = SemVer.parse(version)
    if ver is None:
        return True
    cleaned = constraint.strip()
    if not cleaned or cleaned in ("*", "x", "X", "latest", "workspace:*"):
        return not ver.is_prerelease

    branches = [b.strip() for b in cleaned.split("||")]
    parsed_any = False
    for branch in branches:
        comparators = _expand_branch(branch)
        if comparators is None:
            continue
        parsed_any = True
        if ver.is_prerelease:
            allowed_pre = any(
                bound.is_prerelease
                and (bound.major, bound.minor, bound.patch) == (ver.major, ver.minor, ver.patch)
                for _, bound in comparators
            )
            if not allowed_pre:
                continue
        if all(_matches_comparator(ver, op, bound) for op, bound in comparators):
            return True

    # If constraint was an unparseable non-semver specifier (e.g., git URL), do not falsely flag as blocking.
    return not parsed_any


def satisfies_pypi_specifier(version: str, constraint: str) -> bool:
    cleaned = constraint.strip()
    if not cleaned or cleaned == "*":
        return True
    try:
        ver = Version(version)
        spec = SpecifierSet(cleaned)
    except (InvalidVersion, InvalidSpecifier):
        return True
    return spec.contains(ver, prereleases=ver.is_prerelease)


def satisfies_constraint(ecosystem: Ecosystem, version: str, constraint: str) -> bool:
    if ecosystem == "npm":
        return satisfies_npm_range(version, constraint)
    return satisfies_pypi_specifier(version, constraint)


def compare_versions(ecosystem: Ecosystem, v1: str, v2: str) -> int:
    if ecosystem == "npm":
        s1, s2 = SemVer.parse(v1), SemVer.parse(v2)
        if s1 is not None and s2 is not None:
            if s1 < s2:
                return -1
            if s1 > s2:
                return 1
            return 0
    else:
        try:
            p1, p2 = Version(v1), Version(v2)
            if p1 < p2:
                return -1
            if p1 > p2:
                return 1
            return 0
        except InvalidVersion:
            pass
    if v1 < v2:
        return -1
    if v1 > v2:
        return 1
    return 0


def is_prerelease(ecosystem: Ecosystem, version: str) -> bool:
    if ecosystem == "npm":
        sv = SemVer.parse(version)
        return sv.is_prerelease if sv is not None else ("-" in version)
    try:
        return Version(version).is_prerelease or Version(version).is_devrelease
    except InvalidVersion:
        return False


def normalize_package_name(ecosystem: Ecosystem, name: str) -> str:
    if ecosystem == "pypi":
        return canonicalize_name(name)
    return name.strip()


def make_purl(ecosystem: Ecosystem, name: str, version: str) -> str:
    if ecosystem == "pypi":
        norm = canonicalize_name(name)
        return f"pkg:pypi/{norm}@{version}"
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        return f"pkg:npm/{quote(scope, safe='')}/{pkg}@{version}"
    return f"pkg:npm/{name}@{version}"
