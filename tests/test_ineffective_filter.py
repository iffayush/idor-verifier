import pytest

from idor_verifier.rules.ineffective_filter import check

MODELS = """
class Project(db.Model): ...
class Person(db.Model): ...
class Bill(db.Model): ...

def handler(id, project):
    return {query}
"""


@pytest.fixture
def lines(project):
    return lambda query: [f.function for f in check(project(MODELS.replace("{query}", query)))]


@pytest.mark.parametrize("query", [
    "Person.query.filter(id == id).first()",
    "Person.query.filter(Person.id == Person.id).first()",
    "Person.query.filter(Person.id == id).filter(Project.id == project.id).one()",
    "Person.query.filter(Person.id == id, Project.id == project.id).one()",
    "Person.query.filter(and_(Person.id == id, Project.id == project.id)).one()",
    "Person.query.filter((Person.id == id) & (Project.id == project.id)).one()",
    "db.session.query(Person).filter(Person.id == id, Project.id == project.id).one()",
    "db.session.scalars(select(Person).where(Person.id == id, Project.id == project.id)).one()",
])
def test_filters_with_no_effect(lines, query):
    assert lines(query) == ["handler"]


@pytest.mark.parametrize("query", [
    "Person.query.filter(Person.id == id).filter(Person.project_id == project.id).one()",
    "Person.query.join(Project).filter(Person.id == id, Project.id == project.id).one()",
    "Person.query.filter(Person.project_id == Project.id, Project.id == project.id).one()",
    "Bill.query.filter(Bill.payer_id == Person.id, Person.project_id == Project.id, Project.id == project.id).all()",
    "Bill.query.filter(Project.id == project.id, Person.project_id == Project.id, Bill.payer_id == Person.id).all()",
    "Person.query.filter_by(id=id).first()",
    "Person.query.filter(Person.kind == Kind.ADMIN).all()",
])
def test_filters_that_work(lines, query):
    assert lines(query) == []
