import sqlite3

import pytest

import app as app_module

API_TOKEN = "test-api-token-not-a-real-secret"


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "users.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    conn.executemany(
        "INSERT INTO users (id, name, email) VALUES (?, ?, ?)",
        [(1, "alice", "alice@example.com"), (2, "bob", "bob@example.com")],
    )
    conn.commit()
    conn.close()
    return path


@pytest.fixture
def client(db_path, monkeypatch):
    monkeypatch.setattr(app_module, "DB_PATH", str(db_path))
    monkeypatch.setenv(app_module.API_TOKEN_ENV, API_TOKEN)
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


@pytest.fixture
def auth():
    return {"X-API-Key": API_TOKEN}


# --- authentication -------------------------------------------------------


def test_anonymous_request_is_rejected(client):
    response = client.get("/users?id=1")

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}


def test_anonymous_request_does_not_leak_user_data(client):
    response = client.get("/users?id=1")

    assert b"alice" not in response.data
    assert b"alice@example.com" not in response.data


@pytest.mark.parametrize("headers", [{"X-API-Key": ""}, {"X-API-Key": "wrong-token"}])
def test_invalid_api_key_is_rejected(client, headers):
    response = client.get("/users?id=1", headers=headers)

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}


def test_non_ascii_api_key_is_rejected_without_crashing(client):
    response = client.get("/users?id=1", headers={"X-API-Key": "tökén"})

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}


def test_bearer_token_is_accepted(client):
    response = client.get(
        "/users?id=1", headers={"Authorization": f"Bearer {API_TOKEN}"}
    )

    assert response.status_code == 200
    assert response.get_json() == [[1, "alice", "alice@example.com"]]


def test_fails_closed_when_token_is_not_configured(client, monkeypatch):
    monkeypatch.delenv(app_module.API_TOKEN_ENV, raising=False)

    for headers in ({}, {"X-API-Key": ""}, {"X-API-Key": "anything"}):
        response = client.get("/users?id=1", headers=headers)
        assert response.status_code == 503
        assert response.get_json() == {"error": "authentication is not configured"}
        assert b"alice" not in response.data


def test_authentication_happens_before_database_access(client, monkeypatch, tmp_path):
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "does-not-exist" / "x.db"))

    response = client.get("/users", query_string={"id": "1 OR 1=1"})

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}


# --- authorized lookups ---------------------------------------------------


def test_returns_requested_user(client, auth):
    response = client.get("/users?id=1", headers=auth)

    assert response.status_code == 200
    assert response.get_json() == [[1, "alice", "alice@example.com"]]


def test_unknown_id_returns_empty_list(client, auth):
    response = client.get("/users?id=999", headers=auth)

    assert response.status_code == 200
    assert response.get_json() == []


@pytest.mark.parametrize("payload", ["-1", "0", "-9223372036854775808", "9223372036854775807"])
def test_valid_integer_ids_are_accepted(client, auth, payload):
    response = client.get("/users", query_string={"id": payload}, headers=auth)

    assert response.status_code == 200
    assert response.get_json() == []


def test_missing_id_is_rejected(client, auth):
    response = client.get("/users", headers=auth)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id query parameter is required"}


# --- input validation / injection ----------------------------------------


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
        "1'--",
        "1 AND 1=1",
        "1) OR (1=1",
        "1\tOR\t1=1",
        "1\nOR 1=1",
    ],
)
def test_sql_injection_payloads_are_rejected(client, auth, payload):
    response = client.get("/users", query_string={"id": payload}, headers=auth)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "abc",
        "1.5",
        "1e3",
        "1,2",
        "1_0",
        " 1 ",
        "\t1",
        "1\n",
        "+1",
        "0x1",
        "0b1",
        "١",
        "１",
        "1 2",
        "- 1",
        "--1",
    ],
)
def test_non_canonical_integer_ids_are_rejected(client, auth, payload):
    response = client.get("/users", query_string={"id": payload}, headers=auth)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize(
    "payload",
    [
        "9223372036854775808",
        "-9223372036854775809",
        "9999999999999999999",
        "9" * 19,
        "1" * 400,
    ],
)
def test_out_of_range_ids_are_rejected(client, auth, payload):
    response = client.get("/users", query_string={"id": payload}, headers=auth)

    assert response.status_code == 400
    assert response.get_json()["error"] in {"id must be an integer", "id is out of range"}


def test_injection_attempt_does_not_modify_database(client, auth):
    for payload in ("1; DROP TABLE users; --", "1 OR 1=1", "-1 UNION SELECT id, name, email FROM users"):
        client.get("/users", query_string={"id": payload}, headers=auth)

    response = client.get("/users?id=2", headers=auth)

    assert response.status_code == 200
    assert response.get_json() == [[2, "bob", "bob@example.com"]]

