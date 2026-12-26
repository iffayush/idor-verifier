"""One user's browser: its own cookies, and requests to an app on this machine only."""

import html.parser
import http.cookiejar
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass


class Inconclusive(Exception):
    """Something needed for a fair test did not work, so no verdict can be given."""


def require(condition, message):
    if not condition:
        raise Inconclusive(message)


def unique(label):
    return f"{label}{secrets.token_hex(5)}"


@dataclass(frozen=True)
class Response:
    status: int
    text: str

    def json(self):
        try:
            return json.loads(self.text)
        except ValueError:
            raise Inconclusive(f"expected JSON but got HTTP {self.status}: {self.text[:80]!r}") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Session:
    """A plan subclasses this as `User` and adds sign_up(role)."""

    def __init__(self, base):
        self.base = local_only(base)
        self.log = []  # "POST /path -> HTTP 200", without bodies, so no passwords or tokens
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect,
            urllib.request.HTTPCookieProcessor(self.cookies))

    def get(self, path, headers=None):
        """Fetch a page, following redirects as long as they stay on the same app."""
        for _ in range(5):
            response, location = self._send("GET", path, None, headers)
            target = urllib.parse.urljoin(self.base + path, location or "")
            if not location or not target.startswith(self.base + "/"):
                return response
            path = target.removeprefix(self.base)
        raise Inconclusive(f"too many redirects at {path}")

    def post(self, path, form=None, json=None, headers=None, method="POST"):
        """Send a form or JSON. Redirects are not followed. Bytes in a form are sent as a file."""
        body, kind = encode(form, json)
        return self._send(method, path, body, {"Content-Type": kind, **(headers or {})})[0]

    def fill(self, path, values):
        """The form on a page that has these fields, filled in, hidden fields such as CSRF included.

        `postTitle` and `post_title` count as the same field, because apps rename fields.
        """
        values = {plain(name): value for name, value in values.items()}
        for form in read_forms(self.get(path).text):
            if values.keys() <= {plain(name) for name in form}:
                return {name: values.get(plain(name), default) for name, default in form.items()
                        if default is not None or plain(name) in values}
        raise Inconclusive(f"no form on {path} has the fields {', '.join(values)}")

    def _send(self, method, path, body, headers):
        require(path.startswith("/") and not path.startswith("//"), f"not a path on this app: {path}")
        url = self.base + path
        request = urllib.request.Request(
            url, body, {"Accept-Language": "en", "Referer": url, **(headers or {})}, method=method)
        try:
            reply = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            reply = error
        with reply:
            text = reply.read().decode("utf-8", "replace")
            self.log.append(f"{method} {path} -> HTTP {reply.status}")
            return Response(reply.status, text), reply.headers.get("Location")


def local_only(base):
    """IDOR Verifier attacks what it is pointed at, so it only accepts an app on this machine."""
    url = urllib.parse.urlsplit(base)
    if url.scheme != "http" or url.hostname != "127.0.0.1" or not url.port or url.path.strip("/"):
        raise ValueError(f"{base} is not allowed: IDOR Verifier only tests http://127.0.0.1:PORT")
    return f"http://127.0.0.1:{url.port}"


def encode(form, json_body):
    if json_body is not None:
        return json.dumps(json_body).encode(), "application/json"
    form = form or {}
    if not any(isinstance(value, bytes) for value in form.values()):
        return urllib.parse.urlencode(form, doseq=True).encode(), "application/x-www-form-urlencoded"
    boundary = secrets.token_hex(16)
    parts = b""
    for name, value in form.items():
        is_file = isinstance(value, bytes)
        extra = '; filename="file.png"\r\nContent-Type: image/png' if is_file else ""
        parts += f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"{extra}\r\n\r\n'.encode()
        parts += (value if is_file else str(value).encode()) + b"\r\n"
    return parts + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"


def plain(name):
    return name.replace("_", "").replace("-", "").lower()


def read_forms(page):
    """Each form as {field: default}. None marks a field a browser would not send by itself."""
    parser = _FormParser()
    parser.feed(page)
    return parser.forms


class _FormParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.open, self.select = [], False, None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.forms.append({})
            self.open = True
        elif self.open and attrs.get("name") and tag in ("input", "textarea", "select", "button"):
            kind = attrs.get("type", "").lower()
            silent = (tag == "button" or kind in ("submit", "button", "image", "file")
                      or kind in ("checkbox", "radio") and "checked" not in attrs)
            self.forms[-1].setdefault(attrs["name"], None if silent else attrs.get("value") or "")
            self.select = attrs["name"] if tag == "select" else None
        elif self.select and tag == "option":  # a dropdown sends its selected or first option
            if "selected" in attrs or not self.forms[-1][self.select]:
                self.forms[-1][self.select] = attrs.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.open = False
        if tag in ("form", "select"):
            self.select = None
