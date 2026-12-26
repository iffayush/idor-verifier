import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from idor_verifier.session import Inconclusive, Session, local_only, read_forms

PAGE = """
<form><input name="q"></form>
<form><input type="hidden" name="csrf_token" value="a&amp;b"><input name="postTitle">
<input type="checkbox" name="pinned"><input type="file" name="post_banner">
<button name="deleteButton">x</button></form>
"""


@pytest.fixture
def session():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            moves = {"/old": "/form", "/away": "http://example.invalid/", "/loop": "/loop"}
            self.send_response(302 if self.path in moves else 200)
            if self.path in moves:
                self.send_header("Location", moves[self.path])
            self.send_header("Set-Cookie", "user=1")
            self.end_headers()
            self.wfile.write(PAGE.encode() if self.path == "/form" else str(self.headers["Cookie"]).encode())

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(500)
            self.end_headers()
            self.wfile.write(self.headers["Content-Type"].encode() + b"\n" + body)

        def log_message(self, *args): ...

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield Session(f"http://127.0.0.1:{server.server_port}")
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("url", [
    "http://example.com", "https://127.0.0.1:80", "http://127.0.0.1", "http://0.0.0.0:80",
    "http://127.0.0.1.example.com:80", "http://127.0.0.1:80@example.com:80", "http://127.0.0.1:80/app",
])
def test_only_this_machine_can_be_tested(url):
    with pytest.raises(ValueError):
        local_only(url)


def test_paths_cannot_leave_the_app(session):
    for path in ("//example.com/", "@example.com/", "http://example.com/"):
        with pytest.raises(Inconclusive):
            session.get(path)


def test_fill_keeps_hidden_fields_and_leaves_out_what_a_browser_would(session):
    assert session.fill("/form", {"post_title": "Hi"}) == {"csrf_token": "a&b", "postTitle": "Hi"}
    assert session.fill("/form", {"postbanner": b"x"})["post_banner"] == b"x"
    with pytest.raises(Inconclusive):
        session.fill("/form", {"missing": "x"})


def test_dropdowns_send_the_selected_or_first_option():
    page = """<form><select name="a"><option value="1"><option value="2"></select>
              <select name="b"><option value="1"><option value="2" selected><option value="3"></select></form>"""
    assert read_forms(page) == [{"a": "1", "b": "2"}]


def test_redirects_are_followed_inside_the_app_only(session):
    assert "postTitle" in session.get("/old").text
    assert session.get("/away").status == 302
    with pytest.raises(Inconclusive):
        session.get("/loop")


def test_each_session_has_its_own_cookies(session):
    session.get("/")
    assert session.get("/").text == "user=1"
    assert Session(session.base).get("/").text == "None"


def test_post_encodings_and_error_pages(session):
    assert session.post("/", form={"a": "1"}).text.endswith("a=1")
    assert session.post("/", json={"a": 1}).text == 'application/json\n{"a": 1}'
    upload = session.post("/", form={"a": "1", "f": b"data"})
    assert upload.status == 500 and 'name="f"; filename="file.png"' in upload.text
    assert session.log[-1] == "POST / -> HTTP 500"
