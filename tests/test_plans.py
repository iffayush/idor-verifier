"""The practice plans must point at functions that really exist, or findings never get confirmed."""

import ast

import pytest

from test_practice_apps import TARGETS
from idor_verifier.project import load, walk
from idor_verifier.prove import load_plan


@pytest.mark.parametrize("plan, app", [
    ("ihatemoney", "ihatemoney-4.1.4"), ("booklogr", "booklogr-1.8.0"), ("flaskblog", "flaskblog-2.8.0")])
def test_plans_cover_real_functions(plan, app):
    if not (TARGETS / app).is_dir():
        pytest.skip(f"{app} is not downloaded")
    functions = {f"{module.path}:{scope}.{node.name}".replace(":.", ":")
                 for module in load(TARGETS / app).modules for node, scope in walk(module.tree)
                 if isinstance(node, ast.FunctionDef)}
    for check in load_plan(TARGETS.parent / "plans" / f"{plan}.py").CHECKS:
        assert check.covers and {place.split("(")[0] for place in check.covers} <= functions
