"""Prove a finding on the running app, with two users: a victim and an attacker.

A verdict comes from what happened to the victim's data, read back as the victim. Status codes are
kept as evidence but never decide anything.
"""

import importlib.util
import time
from dataclasses import dataclass, field
from pathlib import Path

from .session import Inconclusive, Session, require

VULNERABLE, BLOCKED, INCONCLUSIVE = "VULNERABLE", "BLOCKED", "INCONCLUSIVE"

# Apps sometimes drop a request, for example when their database is locked. The attack gets as many
# tries as the controls do, or a dropped attack would be reported as BLOCKED.
TRIES = 3


class Check:
    """One action that only an object's owner may do. A plan subclasses this."""

    covers = ()   # findings this tests, as the `test id` that `idor-verifier scan` shows
    settle = 0.0  # seconds to allow for changes the app makes in the background

    def create(self, user):
        """Make a new object as this user and return its id."""
        raise NotImplementedError

    def act(self, user, id):
        """Do the action to that object as this user. A refusal is not an error."""
        raise NotImplementedError

    def read(self, user):
        """Return {id: state} for every object this user owns, as seen by this user."""
        raise NotImplementedError


@dataclass
class Result:
    check: Check
    verdict: str = INCONCLUSIVE
    reason: str = ""
    evidence: list[str] = field(default_factory=list)


def prove(check, user_class, base):
    result = Result(check)
    try:
        result.verdict, result.reason = _run(check, user_class, base, result.evidence)
    except Inconclusive as problem:
        result.reason = str(problem)
    except Exception as error:  # a crash in a plan or the app must never look like BLOCKED
        result.reason = f"{type(error).__name__}: {error}"
    return result


def _run(check, user_class, base, evidence):
    victim, attacker = user_class(base), user_class(base)
    victim.sign_up("victim")
    attacker.sign_up("attacker")
    spare, target = check.create(victim), check.create(victim)
    own = check.create(attacker)

    # The users must be separate, or a change would prove nothing.
    victims, attackers = check.read(victim), check.read(attacker)
    require(spare in victims and target in victims, "the victim cannot see the objects they created")
    require(own in attackers, "the attacker cannot see the object they created")
    require(not victims.keys() & attackers.keys(), "the two users can see the same objects")

    # Owner control: the action works for the rightful owner.
    require(_act(check, victim, spare, victim)[2], "the owner's own action changed nothing")
    evidence.append(f"owner control: the victim did this to their own object {spare}, and it worked")

    # Attack: the same action, by the attacker, on the victim's other object.
    require(target in _steady(check, victim), "the target disappeared before the attack")
    sent = len(attacker.log)
    before, after, changed = _act(check, attacker, target, victim)
    evidence.append(f"attack: the attacker did it to the victim's object {target}: {'; '.join(dict.fromkeys(attacker.log[sent:]))}")
    if changed:
        for id in sorted(before.keys() | after.keys(), key=str):
            if before.get(id) != after.get(id):
                evidence.append(f"victim's object {id}: {before.get(id, 'absent')} -> {after.get(id, 'GONE')}")
        return VULNERABLE, "the attacker changed the victim's data"
    evidence.append("the victim's data did not change")

    # "Nothing happened" only means BLOCKED if the attacker's request was a good one.
    require(_act(check, attacker, own, attacker)[2],
            "the attacker cannot do this to their own object either, so the refusal proves nothing")
    evidence.append(f"attacker control: the attacker did it to their own object {own}, and it worked")
    require(_act(check, victim, target, victim)[2],
            "the owner cannot do this to the target either, so the refusal proves nothing")
    evidence.append(f"replay: the victim then did it to object {target}, and it worked")
    return BLOCKED, "the attacker was refused, and the owner can still do it"


def _act(check, actor, id, owner):
    """Act on an object and return (before, after, changed), read as the owner."""
    before = _steady(check, owner)
    for _ in range(TRIES):
        check.act(actor, id)
        after = check.read(owner)
        if after == before and check.settle:
            time.sleep(check.settle)
            after = check.read(owner)
        if after != before:
            break
    return before, after, after != before


def _steady(check, user):
    """Read until nothing is still changing by itself."""
    state = check.read(user)
    for _ in range(5):
        time.sleep(check.settle)
        previous, state = state, check.read(user)
        if state == previous:
            return state
    raise Inconclusive("the data keeps changing on its own")


def wait_for(base, seconds=40):
    """Give an app that was just started time to answer."""
    end = time.monotonic() + seconds
    while True:
        try:
            if Session(base).get("/").status < 500:
                return
        except OSError:
            pass
        if time.monotonic() > end:
            raise Inconclusive(f"nothing answers at {base}")
        time.sleep(0.5)


def load_plan(path):
    """Import a plan file. A plan is Python code, so only use plans you trust."""
    path = Path(path).resolve()
    spec = importlib.util.spec_from_file_location(f"idor_verifier_plan_{path.stem}", path)
    if not path.is_file() or spec is None:
        raise ValueError(f"{path} is not a plan file")
    plan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plan)
    if not hasattr(plan, "User") or not getattr(plan, "CHECKS", None):
        raise ValueError(f"{path} must define User and CHECKS")
    return plan


def status_of(finding, results):
    """What the live tests say about a finding made by reading code."""
    verdicts = {r.verdict for r in results if finding.place in r.check.covers}
    if VULNERABLE in verdicts:
        return "CONFIRMED on the running app"
    if INCONCLUSIVE in verdicts:
        return "inconclusive, the live test did not work"
    if BLOCKED in verdicts:
        return "not reproduced, the live test was blocked"
    return "unconfirmed, no live test covers it"
