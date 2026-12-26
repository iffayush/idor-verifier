from idor_verifier.routes import find_routes


def listed(project):
    return [(r.url, ",".join(r.methods), r.handler) for r in find_routes(project)]


def test_route_decorator_defaults_to_get_and_reads_methods(project):
    p = project("""
        @app.route("/")
        def home(): ...

        @app.route("/books/<int:id>/notes", methods=["POST", "GET"])
        def notes(id): ...
    """)
    assert listed(p) == [("/", "GET", "home"), ("/books/<int:id>/notes", "GET,POST", "notes")]
    assert find_routes(p)[1].params == ["id"]


def test_one_handler_can_have_two_urls(project):
    p = project("""
        @bp.route("/post/<url_id>")
        @bp.route("/post/<slug>-<url_id>")
        def post(url_id, slug=None): ...
    """)
    assert [r.params for r in find_routes(p)] == [["slug", "url_id"], ["url_id"]]


def test_verb_decorators_are_routes_but_lookalikes_are_not(project):
    p = project("""
        @app.delete("/books/<id>")
        def remove(id): ...

        @cache.get("books")
        def cached(): ...
    """)
    assert listed(p) == [("/books/<id>", "DELETE", "remove")]


def test_register_blueprint_prefix_replaces_the_blueprints_own(project):
    p = project(**{
        "books.py": """
            bp = Blueprint("books", __name__, url_prefix="/old")

            @bp.route("/books")
            def books(): ...
        """,
        "main.py": """
            from .books import bp as books_bp
            app.register_blueprint(books_bp, url_prefix="/v1")
        """})
    assert listed(p) == [("/v1/books", "GET", "books")]


def test_flask_restful_resources(project):
    p = project("""
        api = Blueprint("api", __name__, url_prefix="/api")
        rest = Api(api)

        class Member(Resource):
            def get(self, id): ...
            def delete(self, id): ...
            def helper(self): ...

        rest.add_resource(Member, "/members/<id>")
    """)
    assert listed(p) == [("/api/members/<id>", "DELETE", "Member.delete"),
                         ("/api/members/<id>", "GET", "Member.get")]


def test_routes_it_cannot_read_are_reported_not_dropped(project):
    p = project("""
        @app.route(PREFIX + "/x")
        def dynamic(): ...

        app.add_url_rule("/y", view_func=y)
    """)
    assert listed(p) == []
    assert len(p.warnings) == 2


def test_files_that_do_not_parse_are_reported(project):
    p = project(**{"ok.py": "x = 1", "broken.py": "def ("})
    assert len(p.modules) == 1
    assert "broken.py" in p.warnings[0]
