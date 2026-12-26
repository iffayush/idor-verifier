# Rule 2: missing owner check, explained

**In one line:** the request says *which* object, but nothing checks *whose* it is.

The code is in [missing_owner_check.py](../idor_verifier/rules/missing_owner_check.py). It reads each route from
top to bottom, like a reviewer, and keeps two things in its head:

- **Labels:** what each variable depends on.
- **Proof:** whose ownership has been checked so far.

If an id is used to change something before it's proved, that's a finding.

## Example 1: BookLogr 1.8.0

| Code | What the rule notes |
|---|---|
| `@route("/v1/books/<id>/notes")` | `id` comes from the request: label `id:id` |
| `new_note = Notes(book_id=id, ...)` | `new_note` was built with it: label `obj:id` |
| `new_note.save_to_db()` | Changes something. Is `id` proved? No. **Finding** |

And the fix in 1.9.0:

| Code | What the rule notes |
|---|---|
| `claim_id = get_current_user_id()` | Follows the function, sees it returns the user: label `user` |
| `owns_book = Books...filter(owner_id==claim_id, id==id)` | Id and user in the same lookup: label `owned:id` |
| `if owns_book:` | Inside this `if`, `id` is proved |
| `new_note.save_to_db()` | Changes something, and `id` is proved. No finding |

## Example 2: FlaskBlog's dashboard

```python
if session["userName"].lower() == userName.lower():      # is this your dashboard?
    Delete.post(request.form["postID"])                  # deletes any post
```

There **is** a check here, but it proves `userName`, not `postID`. The first draft of this rule missed
the bug because it treated any comparison with the user as proof of everything. So proof is now kept
for each id separately.

## What counts as proof

| Code | Proves |
|---|---|
| `note.owner_id == current_user.id` | That note |
| A lookup with both the id and the user | That object |
| `current_user.role == "admin"`, `@admin_required` | Everything |
| `if "username" in session`, `@login_required` | Only that someone is logged in, not who |

The order matters too. After `if note.owner_id != current_user.id: abort(403)`, the rest of the route
is proved. A change made *before* that line is still a finding.

`proof()` returns two answers, what is proved if the condition is true and if it's false. That is how
`if not is_admin and not is_author: return` works: getting past it means you are one or the other.

## Functions

`Delete.comment(id)` tells you nothing by itself, so the rule reads that function too, with the labels
of the arguments it was given. That's how it knows FlaskBlog 3.0.0's `delete_comment(id, username)` is
safe: the check is inside.

## Changing or showing

- **Changes** are always reported: saving, deleting, assigning to a field, SQL `UPDATE`, or calling
  something and ignoring its result.
- **Showing** is reported only behind a login. A page anyone can open is probably meant to be public.
- View counters are ignored.

## What it found in the practice apps

11 different findings across all nine versions:

| Findings | Result |
|---|---|
| BookLogr `add_book_note` and `retry_task`; FlaskBlog `post` (comment id), `post` (post id) and `dashboard` | Real: confirmed on the running app |
| BookLogr `edit_book` | False alarm: the live test was blocked |
| I Hate Money `remind_password` | False alarm: anyone may ask for a password reminder |
| Three FlaskBlog statistics pages, and one that records reading time | Not tested live. Any logged-in user can see any post's statistics, which may be intended |

`edit_book` shows why the live test matters. It looks up the book with the user but never checks the
result. For an attacker the book is empty, so the app crashes with a 500 before it saves anything.
Reading the code, it looks unsafe. Running it shows it can't be exploited this way.

## What it misses

- **An id saved next to the user.** `Note(book_id=id, author=current_user)` counts as safe, but it only
  records the user. Reporting it would flag every comment form.
- **Checks in `before_request`.** The rule can't see them, so it may raise a false alarm.
- **Reads without a login.** It assumes they're public.
- **Checks that are there but wrong.** That's rule 1's job.

## Tests

[test_missing_owner_check.py](../tests/test_missing_owner_check.py) has one small route for each safe
and unsafe pattern above.
