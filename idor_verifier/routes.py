"""List every route a Flask app declares, by reading its source."""

import ast
import re
from dataclasses import dataclass

from .project import Module, walk

VERBS = ("get", "post", "put", "patch", "delete")


@dataclass(frozen=True)
class Route:
    url: str
    methods: tuple[str, ...]
    handler: str
    module: Module
    node: ast.FunctionDef

    @property
    def params(self):
        """Names taken from the URL: ["id"] for /books/<int:id>/notes."""
        return re.findall(r"<(?:[^:<>]+:)?([^<>]+)>", self.url)


def find_routes(project):
    prefixes = _blueprint_prefixes(project)
    routes = []
    for module in project.modules:
        for node, scope in walk(module.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{scope}.{node.name}" if scope else node.name
                routes += _decorated(project, module, node, name, prefixes)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "add_resource":
                    routes += _resource(project, module, node, prefixes)
                elif node.func.attr == "add_url_rule":
                    _skipped(project, module, node, "add_url_rule is not supported yet")
    return sorted(routes, key=lambda r: (r.url, r.methods))


def _skipped(project, module, node, reason):
    project.warnings.append(f"{module.path}:{node.lineno}: route skipped, {reason}")


def _decorated(project, module, node, name, prefixes):
    """@app.route("/x", methods=[...]) and @app.get("/x")."""
    for decorator in node.decorator_list:
        if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
            continue
        kind = decorator.func.attr
        url = _text(decorator.args[0]) if decorator.args else _text(_keyword(decorator, "rule"))
        if kind != "route" and not (kind in VERBS and url and url.startswith("/")):
            continue
        if isinstance(node, ast.ClassDef):
            _skipped(project, module, node, "routes on classes are not supported yet")
            continue
        if url is None:
            _skipped(project, module, decorator, "its URL is not a plain string")
            continue
        methods = ("GET",) if kind == "route" else (kind.upper(),)
        listed = _keyword(decorator, "methods")
        if listed is not None:
            values = [_text(e) for e in getattr(listed, "elts", [])]
            if not values or None in values:
                _skipped(project, module, decorator, "its methods are not a plain list")
                continue
            methods = tuple(sorted(v.upper() for v in values))
        prefix = prefixes.get((module.path, _name(decorator.func.value)), "")
        yield Route(prefix + url, methods, name, module, node)


def _resource(project, module, call, prefixes):
    """Flask-RESTful: api.add_resource(BookHandler, "/books/<id>")."""
    class_name = _name(call.args[0]) if call.args else None
    owners = [(m, n) for m in project.modules for n in ast.walk(m.tree)
              if isinstance(n, ast.ClassDef) and n.name == class_name]
    owners.sort(key=lambda owner: owner[0] is not module)  # prefer a class in the same file
    urls = [_text(arg) for arg in call.args[1:]]
    if not owners or not urls or None in urls:
        _skipped(project, module, call, "its class or URL could not be resolved")
        return
    where, node = owners[0]
    prefix = prefixes.get((module.path, _name(call.func.value)), "")
    for url in urls:
        for method in node.body:
            if isinstance(method, ast.FunctionDef) and method.name in VERBS:
                yield Route(prefix + url, (method.name.upper(),), f"{node.name}.{method.name}", where, method)


def _blueprint_prefixes(project):
    """{(file, variable): prefix} for every Blueprint and Flask-RESTful Api."""
    prefixes, apis = {}, []
    for module in project.modules:
        for node, _ in walk(module.tree):
            if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)):
                continue
            made = _name(node.value.func)
            for target in node.targets:
                if made == "Blueprint":
                    prefixes[module.path, _name(target)] = _text(_keyword(node.value, "url_prefix")) or ""
                elif made == "Api":
                    apis.append((module, _name(target), node.value))

    # app.register_blueprint(bp, url_prefix="/x") replaces the blueprint's own prefix.
    for module in project.modules:
        imported = {alias.asname or alias.name: ((node.module or "").split(".")[-1], alias.name)
                    for node in ast.walk(module.tree) if isinstance(node, ast.ImportFrom)
                    for alias in node.names}
        for node in ast.walk(module.tree):
            if not (isinstance(node, ast.Call) and _name(node.func) == "register_blueprint" and node.args):
                continue
            prefix = _text(_keyword(node, "url_prefix"))
            if prefix is None:
                continue
            blueprint = node.args[0]
            if isinstance(blueprint, ast.Attribute):  # books.bp
                source, variable = _name(blueprint.value), blueprint.attr
            else:
                source, variable = imported.get(_name(blueprint), (module.name, _name(blueprint)))
            for other in project.modules:
                if other.name == source and (other.path, variable) in prefixes:
                    prefixes[other.path, variable] = prefix

    for module, variable, call in apis:
        parent = prefixes.get((module.path, _name(call.args[0])), "") if call.args else ""
        prefixes[module.path, variable] = parent + (_text(_keyword(call, "prefix")) or "")
    return prefixes


def _name(node):
    """The last part of a name: `route` for app.route, `app` for app."""
    return getattr(node, "attr", None) or getattr(node, "id", None)


def _text(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keyword(call, name):
    return next((k.value for k in call.keywords if k.arg == name), None)
