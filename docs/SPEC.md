# IDOR Verifier: what it does and what it doesn't

**Problem.** Broken access control is the top web risk, but testing it by hand means repeating every
request as every user, so checks get skipped.

**What IDOR Verifier does.** It reads a Flask app's source, flags access checks that are missing or have no
effect, then proves each one on the running app with two users.

## Versions

| Version | Goal | Done when |
|---|---|---|
| 0.1 Code (done) | List every route; flag suspicious code | Both rules catch the practice bugs and stop flagging that code once it is fixed |
| 0.2 Proof (done) | Try each finding on the running app with two users | Each practice bug gets the right verdict on its vulnerable and fixed versions |
| 0.3 Measure ([code half done](RESULTS-0.3.md)) | Run on the held-out apps | Results are published, including misses |

## Rules

| ID | Finds | Practice bugs |
|---|---|---|
| IDOR001 | A query filter that has no effect | I Hate Money, BookLogr tasks |
| [IDOR002](RULE-2.md) | An object id used with no check on who owns it | BookLogr notes and tasks, FlaskBlog |

## Verdicts

Code findings start as **unconfirmed**. Only a live test can change that, using the verdicts in
[lab/PROTOCOL.md](../lab/PROTOCOL.md): `VULNERABLE`, `BLOCKED` or `INCONCLUSIVE`.

## How a live test decides

IDOR Verifier signs up a victim and an attacker, and each creates their own objects. Then, in order:

1. **Owner control.** The victim does the action to their own object. It must work.
2. **Attack.** The attacker does the same thing to another of the victim's objects. If any of the
   victim's data changes, the verdict is `VULNERABLE`.
3. **Attacker control.** If nothing changed, the attacker does it to their own object. It must work,
   or the attacker's login may simply be broken.
4. **Replay.** The victim does it to the object that was attacked. It must work, or the request may
   have been wrong. Only then is the verdict `BLOCKED`.

Steps 3 and 4 also show that a fix didn't lock out the rightful owner. If any control fails, the
verdict is `INCONCLUSIVE`. The attack gets as many tries as the controls, because apps sometimes drop
a request: BookLogr did, with a locked database.

Each app needs a short plan that says how to sign up, create, act and read back. See
[lab/plans/booklogr.py](../lab/plans/booklogr.py).

A status code is never proof. In the lab, status codes were misleading for three of the four
practice bugs, so IDOR Verifier reads the object back as its owner.

## Ground rules

- Scanned code is parsed, never imported or run. Live tests run in containers on this machine, and
  IDOR Verifier refuses any address other than `http://127.0.0.1:PORT`.
- A plan is Python code that IDOR Verifier runs, so only use plans you trust.
- If IDOR Verifier can't understand something, it says so. A silently skipped route looks like a safe one.
- Rules are built on the practice apps only: I Hate Money, BookLogr, FlaskBlog.
- Held out until 0.3, and first scanned on 27 December 2026 with the rules frozen: FlaskBB, PowerDNS-Admin, Alerta,
  OdoDash, DocsGPT, Calibre-Web, FitTrackee.

## The question 0.3 answers

When code analysis flags a missing check, how many false alarms does a live two-user test remove,
and how many real bugs does it wrongly drop?

## Later

A new frontend, designed from scratch once 0.3 has real results to show.

## Known limits

- Live tests only catch attacks that **change** the victim's data. Reading it is not covered yet.
- Plans are written by hand, and IDOR Verifier can't tell if a plan tests the wrong thing.
- IDOR Verifier doesn't check that the code given with `--source` is the version that is running.

## Not planned

Other languages and frameworks, SQL injection or XSS, AI-based detection.
