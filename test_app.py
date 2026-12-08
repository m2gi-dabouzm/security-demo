import importlib.metadata
import re
import sqlite3

import pytest
from flask import session

import app as app_module

# First Flask releases containing the CVE-2023-30861 fix are 2.2.5 and 2.3.2.
PATCHED_FLASK_VERSION = (2, 2, 5)

app_module.app.secret_key = "test-only-secret"


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "users.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    conn.executemany(
        "INSERT INTO users (id, name, email) VALUES (?, ?, ?)",
        [(1, "alice", "alice@example.com"), (2, "bob", "bob@example.com")],
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(app_module, "DB_PATH", str(db_path))
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


def test_returns_requested_user(client):
    response = client.get("/users?id=1")

    assert response.status_code == 200
    assert response.get_json() == [[1, "alice", "alice@example.com"]]


def test_unknown_id_returns_empty_list(client):
    response = client.get("/users?id=999")

    assert response.status_code == 200
    assert response.get_json() == []


@pytest.mark.parametrize(
    "payload",
    [
        "1 OR 1=1",
        "1 OR 1=1 --",
        "0 OR 1=1",
        "' OR '1'='1",
        "1; DROP TABLE users; --",
        "1 UNION SELECT 1, 'x', 'y'",
        "-1 UNION SELECT id, name, email FROM users",
    ],
)
def test_sql_injection_payloads_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


def test_injection_attempt_does_not_modify_database(client):
    client.get("/users", query_string={"id": "1; DROP TABLE users; --"})

    response = client.get("/users?id=2")

    assert response.status_code == 200
    assert response.get_json() == [[2, "bob", "bob@example.com"]]


@pytest.mark.parametrize("payload", ["", "abc", "1.5", "1e3", "1,2"])
def test_non_integer_ids_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


def test_missing_id_is_rejected(client):
    response = client.get("/users")

    assert response.status_code == 400
    assert response.get_json() == {"error": "id query parameter is required"}


def _release_tuple(version):
    match = re.match(r"\d+(?:\.\d+)*", version)
    return tuple(int(part) for part in match.group(0).split(".")) if match else (0,)


def test_flask_is_patched_for_cve_2023_30861():
    installed = importlib.metadata.version("flask")

    assert _release_tuple(installed) >= PATCHED_FLASK_VERSION, (
        f"Flask {installed} is vulnerable to CVE-2023-30861 (session cookie "
        "disclosure through caching proxies); require 2.2.5, 2.3.2 or newer"
    )


def test_accessed_empty_session_sets_vary_cookie_header():
    with app_module.app.test_request_context("/"):
        session.get("user")
        response = app_module.app.response_class()
        app_module.app.session_interface.save_session(
            app_module.app, session, response
        )

    assert "Cookie" in response.headers.get("Vary", "")


def test_modified_session_sets_vary_cookie_header():
    with app_module.app.test_request_context("/"):
        session["user"] = "alice"
        response = app_module.app.response_class()
        app_module.app.session_interface.save_session(
            app_module.app, session, response
        )

    assert "Cookie" in response.headers.get("Vary", "")
    assert "session=" in response.headers.get("Set-Cookie", "")


def test_cleared_session_sets_vary_cookie_header():
    with app_module.app.test_request_context("/"):
        session["user"] = "alice"
        session.clear()
        response = app_module.app.response_class()
        app_module.app.session_interface.save_session(
            app_module.app, session, response
        )

    assert "Cookie" in response.headers.get("Vary", "")
    assert "session=;" in response.headers.get("Set-Cookie", "")
