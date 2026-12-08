"""Regression tests for CVE-2023-30861.

Vulnerable Flask versions only added the ``Vary: Cookie`` response header when
the session was *accessed* during a request, not when a permanent session was
*refreshed* (re-sent via ``Set-Cookie``) without being accessed. Behind a shared
caching proxy this allowed one client's response, including its ``Set-Cookie``
header, to be cached and served to another client.

The fix (Flask 2.2.5 / 2.3.2) adds ``Vary: Cookie`` whenever the session cookie
is set. These tests fail on the vulnerable version and pass on a patched one.
"""

import re
from importlib.metadata import version

from flask import Flask, session


def _build_app():
    app = Flask(__name__)
    app.secret_key = "test-secret-key"

    @app.route("/login")
    def login():
        session["user"] = "alice"
        session.permanent = True
        return "logged in"

    @app.route("/public")
    def public():
        # Deliberately does not touch ``session``. Because the session is
        # permanent and ``SESSION_REFRESH_EACH_REQUEST`` defaults to True,
        # Flask still re-sends the cookie on this response.
        return "public"

    return app


def _parse_version(raw):
    parts = (re.findall(r"\d+", raw) + ["0", "0", "0"])[:3]
    return tuple(int(part) for part in parts)


def test_permanent_session_refresh_sets_vary_cookie():
    client = _build_app().test_client()

    login = client.get("/login")
    assert "Set-Cookie" in login.headers
    assert "Cookie" in login.headers.get("Vary", "")

    refreshed = client.get("/public")
    # The permanent session is refreshed, so a cookie is re-sent...
    assert "Set-Cookie" in refreshed.headers
    # ...and the response must advertise that it varies on Cookie so that a
    # shared cache cannot reuse it for a different client.
    assert "Cookie" in refreshed.headers.get("Vary", "")


def test_installed_flask_is_not_vulnerable():
    installed = _parse_version(version("flask"))

    # CVE-2023-30861 is fixed in 2.2.5 and 2.3.2; the 2.3.0/2.3.1 releases
    # remain vulnerable.
    assert installed >= (2, 3, 2) or (2, 2, 5) <= installed < (2, 3, 0)
