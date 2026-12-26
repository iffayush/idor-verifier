"""IDOR001: a SQLAlchemy filter that looks like a check but has no effect.

Two real bugs are behind this rule:

    Tasks.query.filter(id == id)
        compares a variable with itself, so every row matches (BookLogr, GHSA-4hmp-gp3v-ff4g)

    Person.query.filter(Person.id == id).filter(Project.id == project.id)
        limits Project, but nothing ties Person to that project, so any person matches
        (I Hate Money, CVE-2020-15120)
"""

import ast

from ..project import Finding, walk

RULE = "IDOR001"
FILTERS = {"filter", "where"}
JOINS = {"join", "outerjoin", "join_from", "select_from"}
STARTS = {"query", "select"}  # session.query(Person), db.select(Person), select(Person)


def check(project):
    models = find_models(project)
    for module in project.modules:
        inner_calls = set()
        for node, scope in walk(module.tree):
            if not isinstance(node, ast.Call) or id(node) in inner_calls:
                continue
            start, steps = read_chain(node)
            inner_calls.update(id(call) for _, call in steps)
            for line, why, fix in problems(start, steps, models):
                yield Finding(RULE, "Filter has no effect", module.path, line, scope or "(module)", why, fix)


def problems(start, steps, models):
    conditions = [c for name, call in steps if name in FILTERS for arg in call.args for c in split(arg)]

    for condition in conditions:
        if ast.dump(condition.left) == ast.dump(condition.comparators[0]):
            text = ast.unparse(condition)
            yield (condition.lineno, f"`{text}` compares a value with itself, so it matches every row.",
                   "Compare the model's column with the value, for example `Model.id == id`.")

    # Which models are tied to the one being looked up, by a join or by a condition between them?
    linked = starting_models(start, steps, models)
    if not linked:
        return
    looked_up = " and ".join(sorted(linked))
    for name, call in steps:
        if name in JOINS:
            linked |= {n.id for n in ast.walk(call) if isinstance(n, ast.Name) and n.id in models}
    sides = [(c, {m for m in (model_of(c.left, models), model_of(c.comparators[0], models)) if m})
             for c in conditions]
    for _ in sides:  # repeat so that links can pass through a third model
        for _, pair in sides:
            if len(pair) == 2 and pair & linked:
                linked |= pair

    for condition, pair in sides:
        if len(pair) == 1 and not pair & linked:
            other = pair.pop()
            yield (condition.lineno,
                   f"This looks up {looked_up}, but `{ast.unparse(condition)}` only limits {other}. "
                   f"Nothing ties the two together, so it does not limit which {looked_up} is returned.",
                   f"Filter on {looked_up}'s own column that points to {other}, or join the two.")


def find_models(project):
    """Names of the database model classes: those built on something called Model or with columns."""
    models = set()
    for module in project.modules:
        for node in ast.walk(module.tree):
            if isinstance(node, ast.ClassDef):
                bases = {getattr(b, "attr", getattr(b, "id", "")) for b in node.bases}
                calls = {getattr(s.value.func, "attr", getattr(s.value.func, "id", ""))
                         for s in node.body
                         if isinstance(s, (ast.Assign, ast.AnnAssign)) and isinstance(s.value, ast.Call)}
                if "Model" in bases or calls & {"Column", "mapped_column"}:
                    models.add(node.name)
    return models


def read_chain(call):
    """Split `Person.query.filter(a).all()` into its start and its [(name, call), ...] steps."""
    steps, node = [], call
    while isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            steps.append((node.func.attr, node))
            node = node.func.value
        else:
            steps.append((getattr(node.func, "id", ""), node))
            break
    return node, steps[::-1]


def starting_models(start, steps, models):
    if isinstance(start, ast.Attribute) and start.attr == "query":  # Person.query
        return {start.value.id} & models if isinstance(start.value, ast.Name) else set()
    name, call = steps[0]
    if name in STARTS:
        return {n.id for arg in call.args for n in ast.walk(arg) if isinstance(n, ast.Name)} & models
    return set()


def split(node):
    """Yield the `==` comparisons in a filter argument, looking inside and_(), or_(), & and |."""
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
        yield node
    elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitAnd, ast.BitOr)):
        yield from split(node.left)
        yield from split(node.right)
    elif isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) in {"and_", "or_"}:
        for arg in node.args:
            yield from split(arg)


def model_of(node, models):
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in models:
        return node.value.id
    return None
