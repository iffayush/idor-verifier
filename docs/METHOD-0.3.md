# Version 0.3: how the test is scored

Written on 27 December 2026, before IDOR Verifier was run on any of these seven apps.

**Rules under test:** commit `23b610a`, unchanged. If a rule is changed later, these results stay as
they are and the new ones are reported separately.

## Known bugs, and where a correct finding must point

The places come from each advisory, narrowed to the functions its fix changed.

| App | Vulnerable → fixed | Functions with the known bug |
|---|---|---|
| FlaskBB | 2.2.0 → 3.0.0 | `ManageForum.post` in `flaskbb/forum/views.py`, or its helper `do_topic_action` |
| PowerDNS-Admin | 2026.08.1 → 2026.11.0 | `manage_user` in `routes/admin.py`; `api_delete_user` in `routes/api.py` |
| Alerta | 9.1.1 → 9.1.2 | `get_heartbeat`, `delete_heartbeat`; `get_blackout`, `update_blackout`, `delete_blackout`; the six `bulk_*` views; `update_note`, `delete_note`; `oembed`; `GrafanaWebhook.incoming` |
| OdoDash | 0.58.0 → 0.59.0 | `edit`, `toggle_favorite`, `delete` in `app/routes/stations.py` |
| DocsGPT | 0.15.0 → 0.16.0 | `ShareConversation.post` in `application/api/user/sharing/routes.py` |
| Calibre-Web | 0.6.15 → 0.6.16 | `create_edit_shelf` in `cps/shelf.py`, or the views that call it |
| FitTrackee | 1.3.5 → 1.3.6 | `revoke_client_tokens` in `fittrackee/oauth2/routes.py` |

FlaskBB, PowerDNS-Admin and Calibre-Web are about roles, not owners, which the rules weren't written
for. They still count as misses if they aren't found.

## Scoring

1. **Found or missed.** An app's bug is *found* if a finding on the vulnerable version is in one of the
   functions above **and** describes the bug in the advisory. The right function for the wrong reason
   is a miss. For apps with several affected functions, the number found is reported too.
2. **Clears after the fix.** The same finding must be gone from the fixed version. If it stays, it's
   reported as "found, but still flagged after the fix".
3. **Every other finding** on the vulnerable version gets one label from reading the code:
   - **Real**: a logged-in user can act on something they shouldn't, and the app's own rules say so.
   - **False alarm**: a check exists that the tool didn't see, or the id can't be misused.
   - **By design**: there is no owner check, but the app means it to be shared, public or admin-only.
   - **Unsure**: reading the code doesn't settle it. Never counted as real.
4. **Precision** is real findings divided by all findings. By design and unsure count against it.
5. **Coverage.** The number of routes found, plus files that couldn't be parsed. An app where
   no routes are found, or where the tool crashes, is a miss.

Labels come from reading code, so they are **not proof**. Only a live test can confirm a finding, and
the live tests are a separate step. Findings that look like unpublished bugs are not named in public
results. They are kept private until the maintainers have been told.
