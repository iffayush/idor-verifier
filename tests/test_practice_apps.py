"""IDOR001 on the real practice apps. Skipped when lab/targets has not been downloaded."""

from pathlib import Path

import pytest

from idor_verifier.project import load
from idor_verifier.rules.ineffective_filter import check

TARGETS = Path(__file__).parent.parent / "lab" / "targets"


def functions(app, file):
    if not (TARGETS / app).is_dir():
        pytest.skip(f"{app} is not downloaded")
    return {f.function for f in check(load(TARGETS / app)) if f.file == file}


def test_i_hate_money_cve_2020_15120():
    bug = {"Person.PersonQuery.get", "Person.PersonQuery.get_by_name"}
    assert functions("ihatemoney-4.1.4", "ihatemoney/models.py") == bug
    assert functions("ihatemoney-4.1.5", "ihatemoney/models.py") == set()


def test_booklogr_task_retry():
    assert functions("booklogr-1.11.1", "api/routes/tasks.py") == {"retry_task"}
    assert functions("booklogr-1.12.0", "api/routes/tasks.py") == set()
