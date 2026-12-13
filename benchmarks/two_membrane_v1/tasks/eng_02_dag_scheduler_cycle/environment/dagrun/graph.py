from __future__ import annotations

from typing import Callable, Iterable


class CycleError(ValueError):
    pass


class DAG:
    def __init__(self) -> None:
        self._tasks: dict[str, Callable[[], object]] = {}
        self._deps: dict[str, list[str]] = {}

    def add_task(self, name: str, fn: Callable[[], object], deps: Iterable[str] = ()) -> None:
        self._tasks[name] = fn
        self._deps[name] = list(deps)

    def task_names(self) -> list[str]:
        return list(self._tasks.keys())

    def deps_of(self, name: str) -> list[str]:
        return list(self._deps[name])

    def fn_of(self, name: str) -> Callable[[], object]:
        return self._tasks[name]
