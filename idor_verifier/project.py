"""Load a Python project as syntax trees. The project's code is never imported or run."""

import ast
import os
import warnings
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {"tests", "test", "migrations", "node_modules", "venv", "env", "site-packages", "build", "dist"}


@dataclass(eq=False)
class Module:
    path: str  # relative to the project root, with forward slashes
    tree: ast.Module

    @property
    def name(self):
        """The name other files import it by: `web` for app/web.py, `app` for app/__init__.py."""
        path = Path(self.path)
        return path.parent.name if path.stem == "__init__" else path.stem


@dataclass
class Project:
    modules: list[Module]
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    rule: str
    title: str
    file: str
    line: int
    function: str
    why: str
    fix: str
    id: str = ""  # the request field at fault, if there is one

    @property
    def place(self):
        """What a live test's `covers` refers to: `app/post.py:post(comment_id)`."""
        return f"{self.file}:{self.function}" + (f"({self.id})" if self.id else "")


def load(root):
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a folder")
    project = Project([])
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if not name.endswith(".py") or name.startswith("test_") or name == "conftest.py":
                continue
            path = Path(folder, name)
            relative = path.relative_to(root).as_posix()
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # style warnings about the scanned code
                    tree = ast.parse(path.read_bytes())
                project.modules.append(Module(relative, tree))
            except (SyntaxError, ValueError) as error:
                project.warnings.append(f"{relative}: could not be parsed ({error})")
    return project


def walk(node, scope=""):
    """Yield (node, scope), outermost first. Scope is the enclosing function, like `Person.get`."""
    for child in ast.iter_child_nodes(node):
        yield child, scope
        inner = scope
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            inner = f"{scope}.{child.name}" if scope else child.name
        yield from walk(child, inner)
