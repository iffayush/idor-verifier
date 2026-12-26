"""Command line: `idor-verifier routes PATH`, `idor-verifier scan PATH` and `idor-verifier prove PLAN URL`."""

import argparse
import sys

from .project import load
from .prove import INCONCLUSIVE, VULNERABLE, load_plan, prove, status_of, wait_for
from .routes import find_routes
from .rules import ALL
from .session import Inconclusive, local_only


def main():
    parser = argparse.ArgumentParser(prog="idor-verifier", description="Find broken access control in Flask source code.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("routes", help="list every route").add_argument("path")
    commands.add_parser("scan", help="run every rule; exits 1 if anything is found").add_argument("path")
    live = commands.add_parser("prove", help="try a plan's checks on a running app, with two users")
    live.add_argument("plan", help="a Python file; it is run, so only use plans you trust")
    live.add_argument("url", help="http://127.0.0.1:PORT")
    live.add_argument("--source", metavar="PATH", help="the app's code: scan it and say which findings are confirmed")
    args = parser.parse_args()

    try:
        if args.command == "prove":
            sys.exit(run_plan(load_plan(args.plan), local_only(args.url), args.source))
        project = load(args.path)
    except (OSError, ValueError, Inconclusive) as error:
        parser.error(str(error))
    routes = find_routes(project)
    found = []
    if args.command == "scan":
        found = find_all(project)
        show_findings(found, routes, lambda finding: "unconfirmed, found by reading code only")
    else:
        for route in routes:
            print(f"{','.join(route.methods):<9} {route.url}  ({route.module.path}:{route.node.lineno} {route.handler})")
    show_coverage(project, routes)
    sys.exit(1 if found else 0)


def run_plan(plan, base, source):
    """Exit code: 1 if anything was proved, 3 if any check gave no answer, otherwise 0."""
    project = load(source) if source else None
    wait_for(base)
    results = []
    for check in plan.CHECKS:
        result = prove(check(), plan.User, base)
        results.append(result)
        print(f"{result.verdict}: {check.__doc__.splitlines()[0]}\n  {result.reason}")
        for line in result.evidence:
            print(f"    {line}")
        print()
    if project:
        routes = find_routes(project)
        show_findings(find_all(project), routes, lambda finding: status_of(finding, results))
        show_coverage(project, routes)
    verdicts = {r.verdict for r in results}
    return 1 if VULNERABLE in verdicts else 3 if INCONCLUSIVE in verdicts else 0


def find_all(project):
    return sorted((f for rule in ALL for f in rule(project)), key=lambda f: (f.file, f.line))


def show_findings(findings, routes, status):
    for f in findings:
        print(f"[{f.rule}] {f.title}\n  where:  {f.file}:{f.line} in {f.function}\n  test id: {f.place}")
        for route in routes:
            if route.module.path == f.file and route.node.lineno <= f.line <= route.node.end_lineno:
                print(f"  route:  {','.join(route.methods)} {route.url}")
        print(f"  why:    {f.why}\n  fix:    {f.fix}\n  status: {status(f)}\n")
    print(f"{len(findings)} finding(s)")


def show_coverage(project, routes):
    print(f"\n{len(project.modules)} files, {len(routes)} routes")
    for warning in project.warnings:
        print(f"warning: {warning}")


if __name__ == "__main__":
    main()
