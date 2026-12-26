"""The verdict logic, on a made-up app that can be broken in different ways."""

import itertools

import pytest

from idor_verifier.project import Finding
from idor_verifier.prove import Check, prove, status_of


class App:
    """Notes with an owner. Each flag is one way for an app, or a test of it, to go wrong."""

    def __init__(self, **flags):
        self.notes, self.ids, self.pending, self.reads, self.requests = {}, itertools.count(1), [], 0, 0
        self.flags = flags

    def __getattr__(self, flag):
        return self.flags.get(flag, False)

    def edit(self, user, id):
        note = self.notes[id]
        self.requests += 1
        if self.drops_two_of_three and self.requests % 3:
            return
        if self.nobody_can_edit or self.attacker_is_logged_out and user == "attacker":
            return
        if self.second_note_is_locked and id == 2:
            return
        if self.always_edits_first_row:
            note = self.notes[1]
        elif note["owner"] != user and not self.no_owner_check:
            return
        change = lambda: note.update(text=note["text"] + "!")
        self.pending.append(change) if self.slow else change()


class User:
    def __init__(self, app):
        self.app, self.log = app, []

    def sign_up(self, role):
        self.name = "same" if self.app.one_shared_account else role


class EditNote(Check):
    """Edit someone else's note"""
    covers = ("app.py:edit", "app.py:edit(note_id)")

    def create(self, user):
        id = next(user.app.ids)
        user.app.notes[id] = {"owner": user.name, "text": "hello"}
        return id

    def act(self, user, id):
        if user.app.plan_crashes and user.name == "attacker":
            raise KeyError("oops")
        user.log.append(f"POST /notes/{id}")
        user.app.edit(user.name, id)

    def read(self, user):
        app = user.app
        app.reads += 1
        if app.slow and app.reads % 2 == 0:  # the change shows up one read late
            while app.pending:
                app.pending.pop()()
        noise = app.reads if app.changes_by_itself else 0
        return {i: (n["text"], noise) for i, n in app.notes.items() if n["owner"] == user.name}


def verdict(**flags):
    check = EditNote()
    check.settle = 0.001
    return prove(check, User, App(**flags))


def test_vulnerable_when_the_victims_data_changes():
    result = verdict(no_owner_check=True)
    assert result.verdict == "VULNERABLE"
    assert "victim's object 2: ('hello', 0) -> ('hello!', 0)" in result.evidence


def test_vulnerable_when_the_wrong_object_of_the_victim_changes():
    """BookLogr's `id == id` always touches the first row, whatever id was asked for."""
    assert verdict(always_edits_first_row=True).verdict == "VULNERABLE"


def test_vulnerable_when_the_change_arrives_late():
    assert verdict(no_owner_check=True, slow=True).verdict == "VULNERABLE"


def test_dropped_requests_do_not_hide_a_bug_or_a_fix():
    assert verdict(no_owner_check=True, drops_two_of_three=True).verdict == "VULNERABLE"
    assert verdict(drops_two_of_three=True).verdict == "BLOCKED"


def test_blocked_when_refused_and_the_owner_still_can():
    assert verdict().verdict == "BLOCKED"


@pytest.mark.parametrize("flag, reason", [
    ("nobody_can_edit", "the owner's own action changed nothing"),
    ("attacker_is_logged_out", "the attacker cannot do this to their own object"),
    ("second_note_is_locked", "the owner cannot do this to the target"),
    ("changes_by_itself", "keeps changing on its own"),
    ("one_shared_account", "can see the same objects"),
    ("plan_crashes", "KeyError"),
])
def test_a_broken_test_is_never_called_blocked(flag, reason):
    result = verdict(**{flag: True})
    assert result.verdict == "INCONCLUSIVE"
    assert reason in result.reason


@pytest.mark.parametrize("flags, function, status", [
    ({"no_owner_check": True}, "edit", "CONFIRMED"),
    ({}, "edit", "not reproduced"),
    ({"nobody_can_edit": True}, "edit", "inconclusive"),
    ({"no_owner_check": True}, "other", "unconfirmed"),
])
def test_findings_get_the_status_of_the_check_that_covers_them(flags, function, status):
    finding = Finding("R", "title", "app.py", 1, function, "why", "fix")
    assert status_of(finding, [verdict(**flags)]).startswith(status)


def test_a_check_on_one_id_says_nothing_about_another_in_the_same_function():
    results = [verdict(no_owner_check=True)]
    finding = lambda id: Finding("R", "title", "app.py", 1, "edit", "why", "fix", id)
    assert status_of(finding("note_id"), results).startswith("CONFIRMED")
    assert status_of(finding("user_id"), results).startswith("unconfirmed")
