# IDOR Verifier

IDOR Verifier finds IDOR and other broken access control bugs in Flask apps: places where one user can
change another user's data. It reads the source code to find a suspicious route, then proves it on the
running app with two users.

```
VULNERABLE: Add a note to another user's book
    owner control: the victim did this to their own object 4, and it worked
    attack: the attacker did it to the victim's object 5: POST /v1/books/5/notes -> HTTP 200
    victim's object 5: [] -> ['noted49109356d']
```

## How it works

1. **Scan.** Two rules read the code without running it. One finds database filters that have no
   effect. The other [follows ids from the request](docs/RULE-2.md) and reports any that are used
   before their owner is checked.
2. **Prove.** IDOR Verifier signs up a victim and an attacker, attacks one as the other, and reads the
   victim's data back. A status code is never treated as proof. If the test itself doesn't work, the
   result is `INCONCLUSIVE`, never `BLOCKED`.

## Use it

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e .[dev]
.venv\Scripts\idor-verifier routes PATH_TO_APP
.venv\Scripts\idor-verifier scan PATH_TO_APP
.venv\Scripts\idor-verifier prove PLAN.py http://127.0.0.1:PORT --source PATH_TO_APP
```

`prove` needs a short plan for each app that says how to sign up, create something, act on it and
read it back. [lab/plans/booklogr.py](lab/plans/booklogr.py) is an example. IDOR Verifier only attacks apps on
your own machine.

## Status

| Version | Goal | Status |
|---|---|---|
| 0.1 | Find suspicious code | Done |
| 0.2 | Prove findings on the running app | Done |
| 0.3 | Measure it on seven apps it has never seen | [Code half done](docs/RESULTS-0.3.md), live tests next |

On the three open-source apps it was built with, it finds and proves four published vulnerabilities.

On seven apps it had never seen, with the rules unchanged, it found the known bug in 2 of 7. Of its 70
findings, 12 were real, including 8 bugs we weren't looking for, all since fixed by the projects. The
[results](docs/RESULTS-0.3.md) list every miss and what caused the false alarms.

The live test only catches attacks that change data, not ones that only read it. See the
[spec](docs/SPEC.md) for the other limits.

## Folders

| Folder | Contents |
|---|---|
| `idor_verifier/` | The tool |
| `tests/` | Its tests: `.venv\Scripts\python -m pytest` |
| `docs/` | The spec, and how rule 2 works |
| `lab/` | Practice apps in containers. Their source isn't included, and there is no setup script yet |

## Licence

[MIT](LICENSE)
