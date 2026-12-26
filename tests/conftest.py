import textwrap

import pytest

from idor_verifier.project import load


@pytest.fixture
def project(tmp_path):
    """Build a tiny project from source text: project("...") or project(**{"web.py": "..."})."""
    def build(source=None, **files):
        for name, text in ({"app.py": source} if source else files).items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text), encoding="utf-8")
        return load(tmp_path)
    return build
