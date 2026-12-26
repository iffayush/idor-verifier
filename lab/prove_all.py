"""Run every plan on every practice version and compare with the published fix versions.

    .venv\\Scripts\\python lab\\prove_all.py

Starts the lab containers, three at a time, and stops the ones it started.
"""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from idor_verifier.prove import load_plan, prove, wait_for
from idor_verifier.session import Inconclusive

V, B = "VULNERABLE", "BLOCKED"
VERSIONS = [  # plan, version, container, port, expected verdict for each check in the plan
    ("ihatemoney", "4.1.4", "idorlab-ihatemoney-vuln", 18101, [V, V]),
    ("ihatemoney", "4.1.5", "idorlab-ihatemoney-fixed", 18102, [B, B]),
    ("ihatemoney", "7.2.1", "idorlab-ihatemoney-latest", 18103, [B, B]),
    ("booklogr", "1.8.0", "idorlab-booklogr-notes-vuln", 18201, [V, B, V]),
    ("booklogr", "1.9.0", "idorlab-booklogr-notes-fixed", 18202, [B, B, V]),
    ("booklogr", "1.11.1", "idorlab-booklogr-tasks-vuln", 18203, [B, B, V]),
    ("booklogr", "1.12.0", "idorlab-booklogr-tasks-fixed", 18204, [B, B, B]),
    ("flaskblog", "2.8.0", "idorlab-flaskblog-vuln", 18301, [V, V, V]),
    ("flaskblog", "3.0.0", "idorlab-flaskblog-fixed", 18302, [B, B, B]),
]


def docker(*args):
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if done.returncode:
        raise Inconclusive(f"docker {args[0]} failed: {done.stderr.strip()}")
    return done.stdout


def run(row):
    name, version, container, port, expected = row
    base = f"http://127.0.0.1:{port}"
    plan = load_plan(Path(__file__).parent / "plans" / f"{name}.py")
    was_running = container in docker("ps", "--format", "{{.Names}}").split()
    try:
        if not was_running:
            docker("start", container)
        wait_for(base)
        if name == "booklogr":  # its RetryTask check needs an app with no tasks yet
            # Only reset once the app is up: a restart while it builds its database breaks it.
            docker("exec", container, "rm", "-f", "/app/instance/books.db")
            docker("restart", "-t", "2", container)
            wait_for(base)
        results = [prove(check(), plan.User, base) for check in plan.CHECKS]
        return [(name, version, r.check.__doc__.splitlines()[0], r.verdict, want, r.reason)
                for r, want in zip(results, expected, strict=True)]
    except Inconclusive as problem:
        return [(name, version, "(all checks)", "INCONCLUSIVE", "", str(problem))]
    finally:
        if not was_running:
            docker("stop", "-t", "2", container)


def main():
    with ThreadPoolExecutor(3) as pool:
        rows = [row for rows in pool.map(run, VERSIONS) for row in rows]
    wrong = 0
    for name, version, title, verdict, want, reason in rows:
        wrong += verdict != want
        print(f"{'ok   ' if verdict == want else 'WRONG'} {name:<10} {version:<7} {verdict:<12} {title}"
              + ("" if verdict == want else f"  (expected {want}: {reason})"))
    print(f"\n{len(rows) - wrong} of {len(rows)} verdicts as expected")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
