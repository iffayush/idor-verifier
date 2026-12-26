# Version 0.3: results on seven unseen apps

IDOR Verifier's rules were built on three apps. This test ran the same rules, unchanged, on seven
others. The [scoring method](METHOD-0.3.md) was written before the first scan.

- **It found the known bug in 2 of 7 apps.**
- **12 of its 70 findings were real (17%).** The rest were false alarms or intended behaviour.
- **8 of the 12 were bugs we weren't looking for.** All 8 have since been fixed by the projects, so
  none is a new discovery.

This covers reading code only. The two-user live test hasn't been run on these apps yet.

## Known bugs

| App | Result | Why |
|---|---|---|
| OdoDash | **Found**, 2 of 3 routes | The third was flagged, but the tool said it shows data when it changes it |
| FitTrackee | **Found** | |
| Alerta | Missed | An ordinary permission decorator was mistaken for an admin check |
| DocsGPT | Missed | Its routes are on classes, which the tool skips |
| FlaskBB | Missed | Its routes are registered through a helper, so the tool saw none of them |
| PowerDNS-Admin | Missed | A role bug, which the rules don't cover |
| Calibre-Web | Missed | A role bug. A nearby view was flagged for a different reason, which doesn't count |

Both bugs it found stop being flagged in the fixed version.

## All 70 findings

| App | Findings | Real | By design | False alarm |
|---|---|---|---|---|
| OdoDash 0.58.0 | 35 | 3 | 3 | 29 |
| Calibre-Web 0.6.15 | 20 | 6 | 0 | 14 |
| FitTrackee 1.3.5 | 10 | 1 | 5 | 4 |
| Alerta 9.1.1 | 3 | 1 | 0 | 2 |
| DocsGPT 0.15.0 | 1 | 1 | 0 | 0 |
| FlaskBB 2.2.0 | 1 | 0 | 1 | 0 |
| PowerDNS-Admin 2026.08.1 | 0 | 0 | 0 | 0 |
| **Total** | **70** | **12** | **9** | **49** |

The labels come from reading the code with AI help, checked in a second pass. They aren't proof.

## Real bugs beyond the known ones

| App | Problem | Fixed in |
|---|---|---|
| Calibre-Web | Any user could get another user's Kobo sync token, and so log in as them (if Kobo sync was on) | [0.6.27](https://github.com/janeczku/calibre-web/commit/d5980541) |
| Calibre-Web | Any user could delete another user's Kobo sync token | 0.6.27 |
| Calibre-Web | Any user could reorder another user's private shelf | 0.6.27 |
| Calibre-Web | Files of books hidden from a user could still be opened | 0.6.27 |
| Calibre-Web | Details of hidden books were shown to Kobo devices | 0.6.27 |
| Calibre-Web | Details of hidden books were shown in the companion feed | 0.6.28 |
| DocsGPT | An internal upload route was open unless a key was set | [0.16.0](https://github.com/arc53/DocsGPT/security/advisories/GHSA-m448-vp23-j393) |
| Alerta | Sign-up accepted a field it shouldn't | 9.3.1 |

The Alerta finding pointed at the right field but explained it poorly. That fix is days old, so the
details are left out here.

## What caused the 49 false alarms

| Cause | Count |
|---|---|
| The app gets the logged-in user from its own helper, which the tool didn't recognise | 22 |
| The check is inside a helper function the tool didn't understand | 14 |
| Ownership is checked in two steps: this part belongs to that vehicle, and that vehicle is yours | 5 |
| An error message that repeats the user's own input was taken for showing data | 3 |
| The check is inside an `if`, and the tool forgot it afterwards | 2 |
| An OAuth client id was taken for an object id | 2 |
| The id picks from a list everyone shares | 1 |

One cause, in one app, accounts for 22 of the 49.

## What it couldn't see

| App | Routes the tool saw |
|---|---|
| OdoDash, Calibre-Web, FitTrackee, PowerDNS-Admin, Alerta | All 788 |
| DocsGPT | 8 of about 80 |
| FlaskBB | 0 of 105 |

Seeing a route doesn't mean checking it. Rule 2 trusts any decorator with a role-like name, so it
skipped 65 of 120 routes in PowerDNS-Admin and 87 of 110 in Alerta. That is right for admin-only
routes and wrong for ordinary permission checks.

Rule 2 also ignores any function whose name ends in `_log`, because it takes it for logging. That
hid no bug here, but it could.

## What this doesn't show

- Seven apps is a small sample, chosen because each has a published access control bug.
- Only findings were reviewed. Other bugs the tool didn't flag weren't counted.
- Whether the live test removes the false alarms is the next thing to measure.

## Next

1. Run the live test on these findings.
2. Fix the causes above. These seven apps then become practice apps, so any new score needs new apps.
