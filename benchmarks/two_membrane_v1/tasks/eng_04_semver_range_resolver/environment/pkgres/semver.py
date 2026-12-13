from __future__ import annotations

import re
from dataclasses import dataclass

SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()
    build: str = ""

    @classmethod
    def parse(cls, raw: str) -> "SemVer":
        m = SEMVER_RE.match(raw.strip())
        if not m:
            raise ValueError(f"invalid semver: {raw!r}")
        pre = tuple(m.group("pre").split(".")) if m.group("pre") else ()
        return cls(
            int(m.group("major")),
            int(m.group("minor")),
            int(m.group("patch")),
            pre,
            m.group("build") or "",
        )

    def _key(self):
        return (self.major, self.minor, self.patch, self.pre)

    def __lt__(self, other: "SemVer") -> bool:
        return self._key() < other._key()

    def __le__(self, other: "SemVer") -> bool:
        return self == other or self < other

    def __str__(self) -> str:
        s = f"{self.major}.{self.minor}.{self.patch}"
        if self.pre:
            s += "-" + ".".join(self.pre)
        if self.build:
            s += "+" + self.build
        return s


def satisfies(version: SemVer | str, range_expr: str) -> bool:
    v = version if isinstance(version, SemVer) else SemVer.parse(version)
    expr = range_expr.strip()
    if expr.startswith("^"):
        base = SemVer.parse(expr[1:])
        upper = SemVer(base.major + 1, 0, 0)
        return base <= v < upper
    if expr.startswith(">="):
        return v >= SemVer.parse(expr[2:])
    if expr.startswith("<"):
        return v < SemVer.parse(expr[1:])
    return v == SemVer.parse(expr)
