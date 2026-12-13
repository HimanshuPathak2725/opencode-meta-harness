from __future__ import annotations

from .semver import SemVer, satisfies


class ResolutionError(ValueError):
    pass


def resolve(
    root_deps: dict[str, str],
    registry: dict[str, dict[str, dict[str, str]]],
) -> dict[str, str]:
    chosen: dict[str, SemVer] = {}
    queue = list(root_deps.items())
    while queue:
        pkg, constraint = queue.pop(0)
        if pkg in chosen:
            if not satisfies(chosen[pkg], constraint):
                raise ResolutionError(f"conflict on {pkg}: {chosen[pkg]} vs {constraint}")
            continue
        avail = sorted((SemVer.parse(v) for v in registry.get(pkg, {})), reverse=True)
        match = next((v for v in avail if satisfies(v, constraint)), None)
        if match is None:
            raise ResolutionError(f"no match for {pkg} {constraint}")
        chosen[pkg] = match
        for dep_pkg, dep_range in registry[pkg][str(match)].items():
            queue.append((dep_pkg, dep_range))
    return {k: str(v) for k, v in chosen.items()}
