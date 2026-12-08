import sqlite3
from importlib.metadata import version

import pytest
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


def test_flask_is_not_vulnerable_to_cve_2023_30861():
    # CVE-2023-30861 is fixed in Flask 2.2.5 and 2.3.2. Versions in the
    # 2.3.0-2.3.1 range remain affected.
    flask_version = Version(version("flask"))

    assert flask_version >= Version("2.2.5")
    assert not (Version("2.3.0") <= flask_version < Version("2.3.2"))


def test_permanent_session_refresh_sets_vary_cookie(client, monkeypatch):
    # A permanent session is refreshed on every request by default. Even when
    # the endpoint does not touch the session, Flask must send "Vary: Cookie"
    # together with "Set-Cookie"; otherwise a shared cache could serve one
    # client's session cookie to another (CVE-2023-30861).
    monkeypatch.setitem(app_module.app.config, "SECRET_KEY", "test-secret")
    monkeypatch.setitem(app_module.app.config, "SESSION_REFRESH_EACH_REQUEST", True)

    with client.session_transaction() as session:
        session.permanent = True
        session["uid"] = 1

    response = client.get("/users?id=1")

    assert response.status_code == 200
    assert "Set-Cookie" in response.headers
    vary = [value.strip() for value in response.headers.get("Vary", "").split(",")]
    assert "Cookie" in vary
