import sqlite3
from importlib.metadata import version

import flask
import pytest

import app as app_module

# First Flask releases containing the fix for CVE-2023-30861.
PATCHED_FLASK_VERSIONS = ((2, 2, 5), (2, 3, 2))


def _parse_version(value):
    parts = []
    for chunk in value.split(".")[:3]:
        digits = "".join(character for character in chunk if character.isdigit())
        parts.append(int(digits or 0))
    return tuple(parts)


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


def test_flask_version_includes_cve_2023_30861_fix():
    installed = _parse_version(version("flask"))

    assert any(installed >= patched for patched in PATCHED_FLASK_VERSIONS), (
        f"Flask {version('flask')} is vulnerable to CVE-2023-30861; "
        f"upgrade to 2.2.5 or 2.3.2+"
    )


def _session_probe_app():
    probe = flask.Flask("cve-2023-30861-probe")
    probe.secret_key = "regression-test-secret"

    @probe.get("/login")
    def login():
        flask.session.permanent = True
        return "ok"

    @probe.get("/plain")
    def plain():
        return "plain"

    return probe


def test_refreshed_permanent_session_is_marked_vary_cookie():
    # CVE-2023-30861: a permanent session is re-issued on every response even when
    # the view never touches the session. Without "Vary: Cookie" a shared cache may
    # store that response and replay one client's Set-Cookie to another client.
    with _session_probe_app().test_client() as probe:
        probe.get("/login")
        response = probe.get("/plain")

    assert "Set-Cookie" in response.headers
    assert "Cookie" in [value.strip() for value in response.headers["Vary"].split(",")]


def test_users_endpoint_never_issues_session_cookie(client):
    response = client.get("/users?id=1")

    assert response.status_code == 200
    assert "Set-Cookie" not in response.headers
