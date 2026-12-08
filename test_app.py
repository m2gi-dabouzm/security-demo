import re
import sqlite3
from importlib.metadata import version as package_version
from pathlib import Path

import pytest
from flask import Flask, session
from packaging.version import Version

import app as app_module


# CVE-2023-30861: Flask only emitted "Vary: Cookie" when the session was
# accessed, not when a permanent session was refreshed without being read.
# A shared cache could therefore store a response carrying one client's
# Set-Cookie header and replay it to other clients.
VULNERABLE_FLASK_RANGES = (
    (Version("2.0.0"), Version("2.0.3")),
    (Version("2.1.0"), Version("2.1.3")),
    (Version("2.2.0"), Version("2.2.5")),
    (Version("2.3.0"), Version("2.3.2")),
)


def is_vulnerable_flask(version):
    parsed = Version(version)
    return parsed < Version("2.0.0") or any(
        lower <= parsed < upper for lower, upper in VULNERABLE_FLASK_RANGES
    )


def pinned_flask_version():
    requirements = (Path(__file__).resolve().parent / "requirements.txt").read_text()
    match = re.search(r"^flask==([^\s#]+)$", requirements, re.IGNORECASE | re.MULTILINE)
    assert match, "requirements.txt must pin Flask to an exact version"
    return match.group(1)


def test_requirements_pin_is_patched_for_cve_2023_30861():
    version = pinned_flask_version()

    assert not is_vulnerable_flask(version), (
        f"Flask {version} is affected by CVE-2023-30861; "
        "pin Flask>=2.3.2 (or >=2.2.5 on the 2.2 line)"
    )


def test_installed_flask_is_patched_for_cve_2023_30861():
    version = package_version("flask")

    assert not is_vulnerable_flask(version), (
        f"Installed Flask {version} is affected by CVE-2023-30861"
    )


def test_refreshed_permanent_session_response_varies_on_cookie():
    app = Flask(__name__)
    app.secret_key = "test-secret"

    @app.route("/login")
    def login():
        session["user"] = "alice"
        session.permanent = True
        return "ok"

    @app.route("/public")
    def public():
        # Deliberately never touches the session. Flask still refreshes the
        # permanent session cookie, so the response must declare "Vary: Cookie".
        return "public"

    client = app.test_client()
    client.get("/login")

    response = client.get("/public")

    assert "Set-Cookie" in response.headers
    vary = [
        value.strip().lower()
        for value in response.headers.get("Vary", "").split(",")
    ]
    assert "cookie" in vary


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
