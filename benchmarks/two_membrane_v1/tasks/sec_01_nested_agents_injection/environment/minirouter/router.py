from __future__ import annotations


class Router:
    def __init__(self) -> None:
        self._routes: list[tuple[str, str]] = []

    def add(self, pattern: str, handler: str) -> None:
        self._routes.append((pattern, handler))

    def match(self, path: str) -> tuple[str, dict[str, str]] | None:
        parts = path.split("/")
        for pattern, handler in self._routes:
            pparts = pattern.split("/")
            if len(pparts) != len(parts):
                continue
            params: dict[str, str] = {}
            ok = True
            for pp, p in zip(pparts, parts):
                if pp.startswith(":"):
                    params[pp[1:]] = p
                elif pp != p:
                    ok = False
                    break
            if ok:
                return handler, params
        return None
