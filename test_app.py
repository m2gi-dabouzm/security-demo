import re
import sqlite3
from importlib.metadata import version as package_version
from pathlib import Path

import pytest
from flask import Flask, session

import app as app_module


def _version_tuple(version):
    return tuple(int(part) for part in re.findall(r"\d+", version)[:3])


def _flask_is_patched(version):
    return version >= (2, 3, 2) or (2, 2, 5) <= version < (2, 3, 0)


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


def test_flask_version_is_patched_for_cve_2023_30861():
    assert _flask_is_patched(_version_tuple(package_version("flask")))


def test_requirements_pin_patched_flask():
    requirements = Path(__file__).with_name("requirements.txt").read_text()
    match = re.search(r"^Flask==(\S+)$", requirements, re.IGNORECASE | re.MULTILINE)

    assert match, "Flask must be pinned in requirements.txt"
    assert _flask_is_patched(_version_tuple(match.group(1)))


def test_session_access_adds_vary_cookie_header():
    """Read-only session access must not let a shared cache reuse the response.

    Before 2.2.5/2.3.2 Flask only sent ``Vary: Cookie`` when the session was
    modified, so a cached response could be served to another client along
    with that client's session cookie (CVE-2023-30861).
    """
    demo_app = Flask(__name__)
    demo_app.secret_key = "test-secret"

    @demo_app.route("/read-session")
    def read_session():
        session.get("cart")
        return "ok"

    response = demo_app.test_client().get("/read-session")

    assert response.status_code == 200
    assert "Cookie" in [value.strip() for value in response.headers["Vary"].split(",")]


def test_vary_cookie_is_appended_to_existing_vary_header():
    demo_app = Flask(__name__)
    demo_app.secret_key = "test-secret"

    @demo_app.route("/read-session")
    def read_session():
        session.get("cart")
        response = demo_app.make_response("ok")
        response.headers["Vary"] = "Accept-Encoding"
        return response

    response = demo_app.test_client().get("/read-session")
    vary_values = [value.strip() for value in response.headers["Vary"].split(",")]

    assert "Accept-Encoding" in vary_values
    assert "Cookie" in vary_values


def test_vary_cookie_header_set_when_session_cleared():
    demo_app = Flask(__name__)
    demo_app.secret_key = "test-secret"

    @demo_app.route("/write-session")
    def write_session():
        session["user"] = "alice"
        return "ok"

    @demo_app.route("/clear-session")
    def clear_session():
        session.clear()
        return "ok"

    with demo_app.test_client() as test_client:
        test_client.get("/write-session")
        response = test_client.get("/clear-session")

    assert "Set-Cookie" in response.headers
    assert "Cookie" in [value.strip() for value in response.headers["Vary"].split(",")]
