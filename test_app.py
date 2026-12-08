import importlib.metadata
import re
import sqlite3
from pathlib import Path

import pytest
from flask import Flask, session
from packaging.version import Version

import app as app_module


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


def _flask_version_is_patched(version):
    parsed = Version(version)

    if parsed.release[:2] == (2, 2):
        return parsed >= Version("2.2.5")

    return parsed >= Version("2.3.2")


def test_installed_flask_is_patched_for_cve_2023_30861():
    version = importlib.metadata.version("flask")

    assert _flask_version_is_patched(version), (
        f"Flask {version} is vulnerable to CVE-2023-30861; "
        "upgrade to >=2.2.5 or >=2.3.2"
    )


def test_requirements_pins_patched_flask():
    requirements = (Path(__file__).with_name("requirements.txt")).read_text()
    match = re.search(
        r"^\s*Flask\s*[=~!<>]=?\s*([0-9][^\s;]*)",
        requirements,
        re.IGNORECASE | re.MULTILINE,
    )

    assert match is not None, "Flask must be pinned in requirements.txt"
    assert _flask_version_is_patched(match.group(1)), (
        f"requirements.txt pins vulnerable Flask {match.group(1)}; "
        "upgrade to >=2.2.5 or >=2.3.2"
    )


@pytest.fixture
def session_app():
    test_app = Flask(__name__)
    test_app.secret_key = "test-secret-key"
    test_app.config["SESSION_REFRESH_EACH_REQUEST"] = True

    @test_app.route("/login")
    def login():
        session.permanent = True
        session["user"] = "alice"
        return "ok"

    @test_app.route("/public")
    def public():
        return "public"

    return test_app


def test_refreshed_session_response_varies_by_cookie(session_app):
    client = session_app.test_client()
    assert client.get("/login").status_code == 200

    # /public never touches the session, but Flask refreshes the permanent
    # cookie. Caches must not serve this response to a different user.
    response = client.get("/public")

    assert response.headers.get("Set-Cookie") is not None
    vary_values = [
        value.strip().lower() for value in response.headers.get("Vary", "").split(",")
    ]
    assert "cookie" in vary_values
