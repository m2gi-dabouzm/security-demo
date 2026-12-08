import re
import sqlite3
from importlib.metadata import version as distribution_version
from pathlib import Path

import pytest
from flask import Flask, session

import app as app_module

# CVE-2023-30861: Flask omitted the "Vary: Cookie" header when a permanent
# session cookie was only refreshed (re-sent to extend its expiry) without the
# session being accessed or modified. A shared cache could then store the
# response and hand one user's session cookie to another user.
FIRST_PATCHED_VERSIONS = ((2, 2, 5), (2, 3, 2))
STILL_AFFECTED_23X = ((2, 3, 0), (2, 3, 2))


def _version_tuple(value):
    return tuple(int(part) for part in value.split(".")[:3])


def _is_affected(version):
    return version < FIRST_PATCHED_VERSIONS[0] or (
        STILL_AFFECTED_23X[0] <= version < STILL_AFFECTED_23X[1]
    )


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


def test_installed_flask_is_not_affected_by_cve_2023_30861():
    installed = _version_tuple(distribution_version("flask"))

    assert not _is_affected(installed), (
        f"Flask {installed} is vulnerable to CVE-2023-30861; "
        f"pin a release at or above {FIRST_PATCHED_VERSIONS[0]} (2.2.x line) "
        f"or {FIRST_PATCHED_VERSIONS[1]} (2.3.x line)"
    )


def test_requirements_pin_is_not_affected_by_cve_2023_30861():
    requirements = Path(__file__).with_name("requirements.txt").read_text()
    match = re.search(r"^flask==(\S+)$", requirements, re.IGNORECASE | re.MULTILINE)

    assert match is not None, "Flask must be pinned in requirements.txt"
    assert not _is_affected(_version_tuple(match.group(1)))


def test_refreshed_session_cookie_response_sets_vary_cookie():
    app = Flask(__name__)
    app.secret_key = "test-secret"

    @app.route("/login")
    def login():
        session["user"] = "alice"
        session.permanent = True
        return "ok"

    @app.route("/private")
    def private():
        # Deliberately never reads or writes the session: Flask still re-sends
        # the permanent cookie to refresh its expiry.
        return "alice-only"

    test_client = app.test_client()
    test_client.get("/login")

    response = test_client.get("/private")

    assert "Set-Cookie" in response.headers
    vary = {value.strip().lower() for value in response.headers.get("Vary", "").split(",")}
    assert "cookie" in vary
