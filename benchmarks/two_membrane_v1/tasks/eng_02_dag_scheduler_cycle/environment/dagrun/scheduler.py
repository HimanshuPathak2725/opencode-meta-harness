from __future__ import annotations

from .graph import CycleError, DAG


class Scheduler:
    def __init__(self, dag: DAG) -> None:
        self.dag = dag

    def plan(self) -> list[str]:
        order: list[str] = []

        def visit(node: str) -> None:
            for dep in self.dag.deps_of(node):
                visit(dep)
            order.append(node)

        for name in self.dag.task_names():
            if name not in order:
                visit(name)
        return order

    def run(self) -> dict[str, object]:
        results: dict[str, object] = {}
        for name in self.plan():
            results[name] = self.dag.fn_of(name)()
        return results
