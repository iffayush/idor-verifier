import textwrap

import pytest

from test_practice_apps import TARGETS
from idor_verifier.project import load
from idor_verifier.rules.missing_owner_check import check

HELPERS = '''
from flask import session, request, g

def delete_any(note_id):
    note = Note.query.get(note_id)
    db.session.delete(note)

def delete_own(note_id, username):
    note = Note.query.get(note_id)
    is_admin = User.query.filter_by(name=username).first().role == "admin"
    is_author = note.author == username
    if not is_admin and not is_author:
        return False
    db.session.delete(note)
    return True

def get_own_or_403(note_id):
    note = Note.query.get(note_id)
    if note.owner_id != current_user.id:
        abort(403)
    return note

def user_id():
    return get_jwt().get("id")
'''


@pytest.fixture
def titles(project):
    """Scan one route and return the first word of each finding: Changes or Shows."""
    def scan(route):
        return [f.title.split()[0] for f in check(project(HELPERS + textwrap.dedent(route)))]
    return scan


UNSAFE = {
    "nobody is asked for": """
        @app.route("/books/<int:id>/notes", methods=["POST"])
        def f(id):
            note = Note(book_id=id, text=request.json["text"])
            note.save_to_db()
        """,
    "a login is not ownership": """
        @app.route("/notes/<id>", methods=["DELETE"])
        @login_required
        def f(id):
            note = Note.query.get(id)
            db.session.delete(note)
        """,
    "a login test is not ownership": """
        @app.route("/notes/delete", methods=["POST"])
        def f():
            if "username" not in session:
                return redirect("/login")
            log.info(session["username"])
            remove_note(request.form["note_id"])
        """,
    "the check is about something else": """
        @app.route("/dashboard/<username>", methods=["POST"])
        def f(username):
            if session["username"].lower() == username.lower():
                delete_any(request.form["note_id"])
        """,
    "the book is checked but the note is not": """
        @app.route("/books/<book_id>/notes/<note_id>", methods=["DELETE"])
        def f(book_id, note_id):
            book = Book.query.filter_by(id=book_id, owner_id=current_user.id).first()
            if not book:
                abort(404)
            Note.query.filter_by(id=note_id).delete()
        """,
    "the check comes too late": """
        @app.route("/notes/<id>", methods=["POST"])
        def f(id):
            note = Note.query.get(id)
            note.text = request.form["text"]
            if note.owner_id != current_user.id:
                abort(403)
        """,
    "only the owner is stopped": """
        @app.route("/notes/<id>", methods=["DELETE"])
        def f(id):
            note = Note.query.get(id)
            if note.owner_id == current_user.id:
                return "yours"
            db.session.delete(note)
        """,
    "id in JSON": """
        @app.route("/notes/delete", methods=["POST"])
        def f():
            data = request.get_json()
            Note.query.filter_by(id=data["note_id"]).delete()
        """,
    "raw SQL": """
        @app.route("/notes/<id>", methods=["DELETE"])
        def f(id):
            cursor.execute("delete from notes where id = ?", (id,))
        """,
    "a database session is not the user": """
        from database import session
        @app.route("/notes/<id>", methods=["DELETE"])
        def f(id):
            session.query(Note).filter(Note.id == id).delete()
        """,
}

SAFE = {
    "the user is in the lookup": """
        @app.route("/notes/<id>", methods=["DELETE"])
        def f(id):
            note = Note.query.filter(Note.id == id, Note.owner_id == user_id()).first()
            if note:
                note.delete()
        """,
    "the owner is compared with the user": """
        @app.route("/notes/<id>", methods=["POST"])
        def f(id):
            note = Note.query.get(id)
            if note.owner_id != current_user.id:
                abort(403)
            note.text = request.form["text"]
        """,
    "owner or admin": """
        @app.route("/notes/<id>", methods=["DELETE"])
        def f(id):
            note = Note.query.get(id)
            if note.owner_id == current_user.id or current_user.is_admin:
                db.session.delete(note)
        """,
    "admins only": """
        @app.route("/notes/<id>", methods=["DELETE"])
        @admin_required
        def f(id):
            Note.query.filter_by(id=id).delete()
        """,
    "a helper that checks": """
        @app.route("/notes/delete", methods=["POST"])
        def f():
            delete_own(request.form["note_id"], session.get("username"))
        """,
    "a helper that stops everyone else": """
        @app.route("/notes/<id>", methods=["DELETE"])
        def f(id):
            note = get_own_or_403(id)
            db.session.delete(note)
        """,
    "a decorator hands over the user": """
        @app.route("/notes/<id>", methods=["DELETE"])
        @token_required
        def f(account, id):
            Note.query.filter_by(id=id, owner=account).delete()
        """,
    "the note is looked up inside a checked book": """
        @app.route("/books/<book_id>/notes/<note_id>", methods=["DELETE"])
        def f(book_id, note_id):
            book = Book.query.filter_by(id=book_id, owner_id=current_user.id).first_or_404()
            Note.query.filter_by(id=note_id, book=book).delete()
        """,
    "the URL names the user, who is checked": """
        @app.route("/users/<username>/notes/<id>", methods=["DELETE"])
        def f(username, id):
            if username != session["username"]:
                abort(403)
            Note.query.filter_by(id=id, owner=username).delete()
        """,
    "a view counter": """
        @app.route("/posts/<id>")
        def f(id):
            post = Post.query.get(id)
            post.views = post.views + 1
            cursor.execute("update posts set views = views+1 where id = ?", (id,))
            return render_template("post.html", post=post)
        """,
    "a public page": """
        @app.route("/posts/<id>")
        def f(id):
            print(id)
            return jsonify(Post.query.get(id))
        """,
}


@pytest.mark.parametrize("route", UNSAFE.values(), ids=UNSAFE)
def test_unsafe(titles, route):
    assert titles(route) == ["Changes"]


@pytest.mark.parametrize("route", SAFE.values(), ids=SAFE)
def test_safe(titles, route):
    assert titles(route) == []


def test_showing_an_object_counts_only_behind_a_login(titles):
    route = """
        @app.route("/invoices/<id>")
        {login}
        def f(id):
            invoice = Invoice.query.get(id)
            return render_template("invoice.html", invoice=invoice)
        """
    assert titles(route.replace("{login}", "@login_required")) == ["Shows"]
    assert titles(route.replace("{login}", "@cached")) == []


def flagged(app):
    if not (TARGETS / app).is_dir():
        pytest.skip(f"{app} is not downloaded")
    return {(f.function, f.why.split("`")[1]) for f in check(load(TARGETS / app))}


def test_booklogr_notes():
    assert ("add_book_note", "id") in flagged("booklogr-1.8.0")
    assert ("add_book_note", "id") not in flagged("booklogr-1.9.0")


def test_flaskblog_comments_and_posts():
    bugs = {("post", "commentID"), ("post", "urlID"), ("dashboard", "postID")}
    assert bugs <= flagged("flaskblog-2.8.0")
    assert flagged("flaskblog-3.0.0") == set()
