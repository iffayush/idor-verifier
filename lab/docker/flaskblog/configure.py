"""Build-time only: make the image's own copy of FlaskBlog 2.8.0 run in the lab.

2.8.0 keeps its settings as constants in settings.py with no environment override.
3.0.0 reads the environment, so nothing is changed there.
"""

import pathlib
import re
import sys

SETTINGS = {
    "APP_HOST": "0.0.0.0",  # inside the container only
    "APP_PORT": 1283,
    "DEBUG_MODE": False,  # no Werkzeug debugger
    "ANALYTICS": False,  # would call api.ipify.org on every post view
    "RECAPTCHA": False,
    "DEFAULT_ADMIN": False,
    "SMTP_SERVER": "127.0.0.1",  # nothing listens here, so no mail can leave
    "SMTP_PORT": 1,
    "SMTP_MAIL": "lab@example.invalid",
    "SMTP_PASSWORD": "",
}

root = pathlib.Path(sys.argv[1])
path = root / "settings.py"
text = path.read_text(encoding="utf-8")

if "os.environ" in text:
    print("settings.py reads the environment: no file changes")
    sys.exit()

for name, value in SETTINGS.items():
    text, count = re.subn(rf"(?m)^{name} = .*$", lambda _: f"{name} = {value!r}", text)
    if count != 1:
        sys.exit(f"{name}: expected 1 line in settings.py, found {count}")
path.write_text(text, encoding="utf-8")
print("settings.py: set " + ", ".join(SETTINGS))

# As released, 2.8.0 cannot create any post: routes/createPost.py line 76 passes an argument to
# generateurlID(), which takes none, so the request dies with a TypeError. Drop the argument.
# This is unrelated to deleting comments; routes/post.py and utils/delete.py are left untouched.
path = root / "routes" / "createPost.py"
text = path.read_text(encoding="utf-8")
if text.count("generateurlID(postTitle)") != 1:
    sys.exit("createPost.py: the broken call was not found exactly once")
path.write_text(text.replace("generateurlID(postTitle)", "generateurlID()"), encoding="utf-8")
print("createPost.py: fixed the generateurlID() call")
