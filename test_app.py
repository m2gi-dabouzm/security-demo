import sqlite3
from importlib.metadata import version as package_version

import pytest
from flask import session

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


def _parse_version(value):
    return tuple(int(part) for part in value.split(".")[:3])


def _is_patched_for_cve_2023_30861(installed):
    # CVE-2023-30861 is fixed in 2.2.5 and 2.3.2 (GHSA-m2qf-hxjv-5gpq).
    if installed >= (2, 3, 2):
        return True
    return (2, 2, 5) <= installed < (2, 3, 0)


def test_flask_is_patched_for_cve_2023_30861():
    installed = _parse_version(package_version("flask"))

    assert _is_patched_for_cve_2023_30861(installed), (
        f"Flask {'.'.join(map(str, installed))} is vulnerable to CVE-2023-30861; "
        "upgrade to >=2.3.2 or >=2.2.5,<2.3.0"
    )


def _session_response(action):
    """Run ``action`` in a request context and return the processed response."""
    flask_app = app_module.app
    original_secret = flask_app.secret_key
    flask_app.secret_key = "regression-test-secret"
    try:
        with flask_app.test_request_context("/users?id=1"):
            action()
            return flask_app.process_response(flask_app.make_response("ok"))
    finally:
        flask_app.secret_key = original_secret


@pytest.mark.parametrize(
    "action",
    [
        # Reading an empty session still makes the response cookie-dependent.
        pytest.param(lambda: session.get("missing"), id="empty-session-accessed"),
        # Clearing the session sends a cookie deletion header.
        pytest.param(
            lambda: (session.__setitem__("probe", "1"), session.clear()),
            id="session-cleared",
        ),
        # Writing to the session sends a new session cookie.
        pytest.param(lambda: session.__setitem__("probe", "1"), id="session-set"),
    ],
)
def test_session_response_sets_vary_cookie(action):
    response = _session_response(action)

    vary = response.headers.get("Vary", "")
    assert "Cookie" in vary.split(", "), (
        "responses that depend on the session cookie must include "
        "'Vary: Cookie' so shared caches cannot replay them to other clients"
    )


def test_response_without_session_access_does_not_set_vary_cookie():
    response = _session_response(lambda: None)

    assert "Cookie" not in response.headers.get("Vary", "").split(", ")
