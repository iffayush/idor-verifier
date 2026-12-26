"""IDOR002: a route uses an object id from the request without checking who owns the object.

Two real bugs are behind this rule:

    new_note = Notes(book_id=id, ...); new_note.save_to_db()
        `id` comes from the URL and nobody asks whose book it is (BookLogr, GHSA-qhfg-96m7-jf43)

    Delete.comment(request.form["commentID"])
        the user is logged in, but may delete any comment (FlaskBlog, CVE-2025-55737)

The rule reads each route from top to bottom, the way a reviewer would. It labels values:

    id:X      the id X, straight from the request
    obj:X     something looked up or built with X
    user      the logged-in user, or something about them
    owned:X   something looked up with both X and the user
    name:X    another part of the URL, such as a username
    check:X   the result of comparing X, or X's owner, with the user; check:* is a role such as admin

and keeps a set of what has been proved so far. Changing something with X before X is proved is a
finding. So is showing it, but only where the app asks for a login: without one it is public.
docs/RULE-2.md walks through examples.
"""

import ast
import re
from dataclasses import dataclass, field

from ..project import Finding, walk
from ..routes import find_routes

RULE = "IDOR002"
FIX = ("Look it up together with the user, for example `filter_by(id=..., owner_id=current_user.id)`, "
       "or compare its owner with the user and stop if they differ.")

ID_NAME = re.compile(r"(^|_)(id|ids|uid|uuid|pk)$|[a-z](ID|IDs|Id|Ids|UUID)$")
NOT_AN_ID = {"page", "year", "month", "day", "limit", "offset", "size", "count"}

USER_NAMES = {"current_user", "session", "g", "get_jwt", "get_jwt_identity"}
USER_ATTRIBUTES = {"current_user", "get_jwt", "get_jwt_identity", "authorization"}  # auth.current_user()
NOT_THE_USER = {"db", "conn", "connection", "cursor", "language", "lang", "locale", "theme"}  # session["language"]

REQUEST_DATA = {"form", "json", "args", "values", "get_json"}
DATA_ARGUMENT = re.compile(r"data|args|json|body|payload|form|params")

LOGIN = re.compile(r"login|logged|auth|jwt|token|user", re.I)
ROLE = re.compile(r"admin|role|permission|staff|superuser|owner|^(can|may)_", re.I)

NO_EFFECT = re.compile(r"(^|[._])(log|logger|logging|print|flash\w*|abort|append|extend)($|\.)", re.I)
CHANGES = {"delete", "remove", "update", "save", "destroy"}
SAME_VALUE = {"int", "str", "bool", "UUID", "dict", "list", "any", "all", "lower", "upper", "strip",
              "escape", "jsonify", "make_response", "render_template"}  # these don't look anything up
SQL_CHANGE = re.compile(r"\s*(insert|update|delete|replace)\b", re.I)
SQL_COUNTER = re.compile(r"\bset\s+(\w+)\s*=\s*\1\s*\+", re.I)  # set views = views + 1


def check(project):
    code = Code(project)
    routes = {}
    for route in find_routes(project):
        routes.setdefault(route.node, []).append(route)
    for function, same in routes.items():
        module, handler = same[0].module, same[0].handler
        reader = Reader(code, module, *starting_point(code, function, same))
        reader.block(function.body)
        for id, (kind, node) in reader.found.items():
            action = "change" if kind == "Changes" else "show"
            yield Finding(RULE, f"{kind} an object without checking its owner", module.path, node.lineno, handler,
                          f"`{id}` comes from the request and `{shorten(node)}` uses it to {action} something. "
                          "Nothing before that checks that it belongs to the logged-in user.", FIX, id)


def starting_point(code, function, routes):
    """The labels of a route's arguments, and what its decorators prove."""
    in_url = {name for route in routes for name in route.params}
    numbers = {name for route in routes for name in re.findall(r"<(?:int|uuid):(\w+)>", route.url)}
    labels, optional = {}, len(function.args.args) - len(function.args.defaults)
    for position, argument in enumerate(function.args.args):
        name = argument.arg
        if name in in_url:
            is_id = ID_NAME.search(name) or name in numbers - NOT_AN_ID
            labels[name] = {f"id:{name}" if is_id else f"name:{name}"}
        elif name not in ("self", "cls") and position < optional:
            # Not from the URL, so a decorator fills it in: request data, or the user it logged in.
            labels[name] = {"body"} if DATA_ARGUMENT.search(name) else {"user"}
    proved = set()
    for decorator in code.decorators(function):
        name = last_name(decorator)
        if ROLE.search(name):
            proved |= {"login", "*"}
        elif LOGIN.search(name):
            proved.add("login")
    return labels, proved


@dataclass
class Outcome:
    """What calling one of the app's own functions does."""
    changed: set = field(default_factory=set)   # ids it changes something with, unproved
    returned: set = field(default_factory=set)  # labels of what it returns
    proved: set = field(default_factory=set)    # what is proved once it has returned


class Code:
    """Finds the app's own functions, so the rule can follow calls into them."""

    def __init__(self, project):
        self.functions, self.classes, self.imports, self.outcomes = {}, {}, {}, {}
        for module in project.modules:
            for node, scope in walk(module.tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions.setdefault(f"{scope}.{node.name}".lstrip("."), []).append((module, node))
                elif isinstance(node, ast.ClassDef):
                    self.classes.update({child: node for child in node.body})
            self.imports[module.path] = {
                alias.asname or alias.name: getattr(node, "module", None) or alias.name
                for node in ast.walk(module.tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names}

    def find(self, module, call):
        """The function being called: `delete_note(...)`, `Delete.note(...)` or `helpers.delete_note(...)`."""
        name, imports = dotted(call.func), self.imports[module.path]
        options = self.functions.get(name, [])
        if not options and name.count(".") == 1 and name.split(".")[0] in imports:
            options = self.functions.get(name.split(".")[1], [])
        same_file = [option for option in options if option[0] is module]
        options = same_file or options
        return options[0] if len(options) == 1 else None

    def decorators(self, function):
        """Its own, and those its class gives to every method."""
        shared = [item for node in getattr(self.classes.get(function), "body", [])
                  if isinstance(node, ast.Assign) and dotted(node.targets[0]) in ("decorators", "method_decorators")
                  for item in getattr(node.value, "elts", [])]
        return function.decorator_list + shared


class Reader:
    """Reads one function from top to bottom."""

    def __init__(self, code, module, labels, proved, depth=0):
        self.code, self.module, self.labels, self.depth = code, module, dict(labels), depth
        self.proved = set(proved)  # ids whose owner was checked, "*" for a role, "login" for any login
        self.found = {}            # {id: (kind, code)}
        self.returned = set()
        self.sql = {}              # {variable: SQL text}

    # Statements

    def block(self, statements):
        for statement in statements:
            self.statement(statement)

    def statement(self, node):
        if isinstance(node, ast.If):
            self.uses(node.test)
            if_true, if_false = self.proof(node.test)
            before = self.proved
            self.proved = before | if_true
            self.block(node.body)
            after_body, self.proved = self.proved, before | if_false
            self.block(node.orelse)
            # Whatever comes next is only reached by the branches that did not stop.
            if stops(node.orelse):
                self.proved = before if stops(node.body) else after_body
            elif not stops(node.body):
                self.proved = both(after_body, self.proved)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            before = self.proved
            if isinstance(node, ast.While):
                self.uses(node.test)
                self.proved = before | self.proof(node.test)[0]
            else:
                self.uses(node.iter)
                self.assign(node.target, node.iter)
            self.block(node.body)
            self.proved = before
            self.block(node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self.uses(item.context_expr)
                if item.optional_vars:
                    self.assign(item.optional_vars, item.context_expr)
            self.block(node.body)
        elif isinstance(node, ast.Try):
            before = self.proved
            self.block(node.body + node.orelse)
            after = self.proved
            for handler in node.handlers:
                self.proved = before
                self.block(handler.body)
            self.proved = after
            self.block(node.finalbody)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            self.uses(node.value)
            for target in getattr(node, "targets", None) or [node.target]:
                self.assign(target, node.value)
        elif isinstance(node, ast.Expr):
            self.uses(node.value, result_unused=True)
        elif isinstance(node, ast.Return) and node.value:
            self.uses(node.value)
            labels = self.label(node.value)
            shown = self.unproved({label for label in labels if label.startswith("obj:")})
            if shown and self.depth == 0 and "login" in self.proved:
                self.report("Shows", shown, node.value)
            self.returned |= self.settled(labels) | {f"check:{id}" for id in self.proved - {"login"}}

    def assign(self, target, value):
        labels = self.label(value)
        if isinstance(target, ast.Name):
            self.labels[target.id] = labels
            self.sql[target.id] = text_of(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for part in target.elts:
                self.assign(part, value)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            owner = self.label(target.value)
            changed = self.unproved(owner)
            counter = isinstance(target, ast.Attribute) and any(
                getattr(n, "attr", None) == target.attr for n in ast.walk(value))  # post.views = post.views + 1
            if isinstance(target, ast.Attribute) and changed and not self.limited(owner) and not counter:
                self.report("Changes", changed, target)
            elif isinstance(target.value, ast.Name):
                self.labels[target.value.id] = owner | labels

    # Uses of an id

    def uses(self, expression, result_unused=False):
        """Report every call in this expression that changes something with an unproved id."""
        for call in ast.walk(expression):
            if not isinstance(call, ast.Call) or NO_EFFECT.search(dotted(call.func)):
                continue
            inputs = self.inputs(call)
            ids = self.unproved(inputs)
            function = self.code.find(self.module, call)
            if function:
                outcome = self.follow(call, function)
                self.proved = self.proved | outcome.proved
                self.report("Changes", outcome.changed & ids, call)
            elif ids and not self.limited(inputs):
                sql = self.sql_of(call)
                # Python code that ignores a call's result is calling it for its effect.
                changes = ((result_unused and call is expression) or last_name(call.func) in CHANGES)
                if sql:
                    changes = SQL_CHANGE.match(sql) and not SQL_COUNTER.search(sql)
                if changes:
                    self.report("Changes", ids, call)
            if last_name(call.func) == "execute" and isinstance(call.func, ast.Attribute):
                cursor = call.func.value  # cursor.execute("select ...") leaves its rows in the cursor
                if isinstance(cursor, ast.Name) and self.sql_of(call):
                    self.labels[cursor.id] = self.label(call)

    def report(self, kind, ids, node):
        for id in ids:
            if id not in self.found or (kind == "Changes" and self.found[id][0] == "Shows"):
                self.found[id] = (kind, node)

    def follow(self, call, function):
        """Read the called function with the labels of the arguments it is given."""
        module, node = function
        names = [a.arg for a in node.args.args]
        if names[:1] in (["self"], ["cls"]):
            names = names[1:]
        given = dict(zip(names, call.args)) | {k.arg: k.value for k in call.keywords if k.arg in names}
        labels = {name: self.settled(self.label(value)) for name, value in given.items()}
        key = (node, frozenset((n, frozenset(v)) for n, v in labels.items()), frozenset(self.proved))
        if key not in self.code.outcomes:
            self.code.outcomes[key] = Outcome()  # the answer while still reading it, if it calls itself
            if self.depth < 5:
                reader = Reader(self.code, module, labels, self.proved, self.depth + 1)
                reader.block(node.body)
                self.code.outcomes[key] = Outcome(set(reader.found), reader.returned, reader.proved)
        return self.code.outcomes[key]

    # Labels

    def label(self, node):
        """What this value depends on."""
        if isinstance(node, ast.Name):
            if node.id in self.labels:
                labels = self.labels[node.id]
                # Once <username> was compared with the user, it is the user.
                return {"user"} if any(f"name:{x}" in labels for x in self.proved) else labels
            source = self.code.imports[self.module.path].get(node.id, "flask")
            return {"user"} if node.id in USER_NAMES and source.startswith("flask") else set()
        if isinstance(node, ast.Attribute):
            if dotted(node.value) == "request" and node.attr in REQUEST_DATA:
                return {"body"}
            if node.attr in USER_ATTRIBUTES:
                return {"user"}
            if node.attr == "data" and ID_NAME.search(last_name(node.value)):  # form.comment_id.data
                return {f"id:{last_name(node.value)}"}
            labels = self.label(node.value)
            if node.attr in NOT_THE_USER:
                return labels - {"user"}
            return labels | {"check:*"} if "user" in labels and ROLE.search(node.attr) else labels
        container, key = lookup(node)
        if key is not None:
            labels = self.label(container)
            if "body" in labels:
                return {f"id:{key}"} if ID_NAME.search(key) else set()
            return labels - {"user"} if key in NOT_THE_USER else labels
        if isinstance(node, ast.Call):
            return self.label_call(node)
        labels = set().union(*(self.label(child) for child in ast.iter_child_nodes(node)))
        if isinstance(node, ast.Compare) and "user" in labels and not is_login_test(node):
            names = {label[5:] for label in labels if label.startswith("name:")}
            labels |= {f"check:{x}" for x in ids_in(labels) | names or {"*"}}
        return labels

    def label_call(self, call):
        name = last_name(call.func)
        if name in ("redirect", "url_for"):
            return set()
        if name == "get_json":
            return {"body"}
        function = self.code.find(self.module, call)
        if function:
            return self.follow(call, function).returned
        inputs = self.inputs(call)
        if name in SAME_VALUE:
            return inputs
        ids, owned = ids_in(inputs), {label for label in inputs if label.startswith("owned:")}
        if self.limited(inputs):
            role = {"check:*"} if ROLE.search(name) and not ids else set()
            return (inputs & {"user"}) | role | owned | {f"owned:{id}" for id in ids}
        return {f"obj:{id}" for id in ids}

    def inputs(self, call):
        """The labels of everything that goes into a call: `note` and `x` in note.save(x)."""
        parts = [*call.args, *(keyword.value for keyword in call.keywords)]
        if isinstance(call.func, ast.Attribute) and call.func.attr != "execute":
            parts.append(call.func.value)
        if isinstance(call.func, ast.Name) or last_name(call.func) in USER_ATTRIBUTES:
            parts.append(call.func)
        return set().union(*map(self.label, parts))

    def limited(self, inputs):
        """True if a call gets the user, or something that was proved to be theirs, next to the id."""
        return ("user" in inputs or any(label.startswith("owned:") for label in inputs)
                or bool(ids_in(inputs) & self.proved))

    def unproved(self, labels):
        return set() if "*" in self.proved else ids_in(labels) - self.proved

    def settled(self, labels):
        """Labels to hand to another function: ids that are already proved count as owned."""
        waiting = self.unproved(labels)
        return {label if not label.startswith(("id:", "obj:")) or label.split(":", 1)[1] in waiting
                else "owned:" + label.split(":", 1)[1] for label in labels}

    def sql_of(self, call):
        if last_name(call.func) != "execute" or not call.args:
            return None
        return self.sql.get(dotted(call.args[0])) or text_of(call.args[0])

    # Proof

    def proof(self, test):
        """What is proved if a condition is true, and what is proved if it is false."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.proof(test.operand)[::-1]
        if isinstance(test, ast.BoolOp):
            sides = [self.proof(value) for value in test.values]
            all_hold = lambda sets: set().union(*sets)
            one_holds = lambda sets: both(*sets) if len(sets) == 2 else both(sets[0], one_holds(sets[1:]))
            true, false = [s[0] for s in sides], [s[1] for s in sides]
            if isinstance(test.op, ast.And):
                return all_hold(true), one_holds(false)
            return one_holds(true), all_hold(false)
        labels = self.label(test)
        found = {label.split(":", 1)[1] for label in labels if label.startswith(("owned:", "check:"))}
        if found or "user" in labels:
            found.add("login")
        refuses = isinstance(test, ast.Compare) and (
            isinstance(test.ops[0], (ast.NotEq, ast.NotIn)) or
            isinstance(test.ops[0], ast.Is) and is_none(test.comparators[0]))
        return (set(), found) if refuses else (found, set())


def both(a, b):
    """What is proved when only one of two things is known to hold. A role ("*") covers every id."""
    return {x for x in a | b if (x in a or "*" in a) and (x in b or "*" in b)}


def is_login_test(compare):
    """`"username" in session` and `user is None` ask if someone is logged in, not who."""
    return (isinstance(compare.ops[0], (ast.In, ast.NotIn)) and isinstance(compare.left, ast.Constant)
            or is_none(compare.comparators[0]))


def is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def stops(statements):
    """True if the code never runs past these statements."""
    if not statements:
        return False
    last = statements[-1]
    if isinstance(last, ast.If):
        return stops(last.body) and stops(last.orelse)
    return (isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break))
            or isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and last_name(last.value.func) == "abort")


def ids_in(labels):
    return {label.split(":", 1)[1] for label in labels if label.startswith(("id:", "obj:"))}


def lookup(node):
    """(container, key) for x["key"] and x.get("key"), otherwise (None, None)."""
    if isinstance(node, ast.Subscript):
        container, key = node.value, node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args \
            and node.func.attr in ("get", "getlist"):
        container, key = node.func.value, node.args[0]
    else:
        return None, None
    return (container, key.value) if isinstance(key, ast.Constant) and isinstance(key.value, str) else (None, None)


def dotted(node):
    """`db.session.add` for that expression. Calls and lookups in the middle are left out."""
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}".lstrip(".")
    return node.id if isinstance(node, ast.Name) else dotted(node.func) if isinstance(node, ast.Call) else ""


def last_name(node):
    return dotted(node).rsplit(".", 1)[-1]


def text_of(node):
    """The first piece of text in an expression: the SQL in "select ...", f"..." or text("...")."""
    if not isinstance(node, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Call)):
        return None
    return next((n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)), None)


def shorten(node):
    text = " ".join(ast.unparse(node).split())
    return text if len(text) <= 70 else text[:67] + "..."
