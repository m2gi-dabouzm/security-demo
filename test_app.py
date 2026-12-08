import sqlite3

import pytest

import app as app_module

API_TOKEN = "test-token-not-a-real-secret"
AUTH_HEADERS = {"X-API-Key": API_TOKEN}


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
    monkeypatch.setenv(app_module.TOKEN_ENV_VAR, API_TOKEN)
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


# --- authentication -------------------------------------------------------


def test_missing_api_token_is_rejected(client):
    response = client.get("/users?id=1")

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}
    assert "alice" not in response.get_data(as_text=True)


def test_wrong_api_token_is_rejected(client):
    response = client.get("/users?id=1", headers={"X-API-Key": "wrong-token"})

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}
    assert "alice" not in response.get_data(as_text=True)


def test_empty_api_token_is_rejected(client):
    response = client.get("/users?id=1", headers={"X-API-Key": ""})

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}


def test_unconfigured_token_fails_closed(client, monkeypatch):
    monkeypatch.delenv(app_module.TOKEN_ENV_VAR)

    response = client.get("/users?id=1", headers=AUTH_HEADERS)

    assert response.status_code == 503
    assert response.get_json() == {"error": "service is not configured"}
    assert "alice" not in response.get_data(as_text=True)


def test_authentication_happens_before_database_access(client, monkeypatch, tmp_path):
    # A path in a missing directory would raise if a connection were attempted.
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "missing" / "users.db"))

    response = client.get("/users?id=1")

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}


# --- successful lookups ---------------------------------------------------


def test_returns_requested_user(client):
    response = client.get("/users?id=1", headers=AUTH_HEADERS)

    assert response.status_code == 200
    assert response.get_json() == [[1, "alice", "alice@example.com"]]


def test_unknown_id_returns_empty_list(client):
    response = client.get("/users?id=999", headers=AUTH_HEADERS)

    assert response.status_code == 200
    assert response.get_json() == []


def test_signed_canonical_ids_still_work(client):
    assert client.get("/users?id=%2B1", headers=AUTH_HEADERS).get_json() == [
        [1, "alice", "alice@example.com"]
    ]
    assert client.get("/users?id=-1", headers=AUTH_HEADERS).get_json() == []


def test_maximum_sqlite_integer_is_accepted(client):
    response = client.get("/users?id=9223372036854775807", headers=AUTH_HEADERS)

    assert response.status_code == 200
    assert response.get_json() == []


# --- input validation -----------------------------------------------------


def test_missing_id_is_rejected(client):
    response = client.get("/users", headers=AUTH_HEADERS)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id query parameter is required"}


@pytest.mark.parametrize("payload", ["", "abc", "1.5", "1e3", "1,2"])
def test_non_integer_ids_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload}, headers=AUTH_HEADERS)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize(
    "payload",
    [
        "1_0",  # int("1_0") == 10: underscore grouping
        "1_",  # trailing underscore
        " 1",  # leading whitespace
        "1 ",  # trailing whitespace
        "\t1",  # tab
        "1\n",  # newline
        "\u0661",  # Arabic-Indic digit one
        "\uff11",  # fullwidth digit one
        "0b1",  # binary literal
        "0o1",  # octal literal
        "0x1",  # hex literal
    ],
)
def test_non_canonical_integer_forms_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload}, headers=AUTH_HEADERS)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize(
    "payload",
    [
        "9223372036854775808",  # 2**63, one past SQLite's INTEGER range
        "-9223372036854775809",
        "9" * 19,
        "9" * 30,
    ],
)
def test_out_of_range_ids_are_rejected_without_server_error(client, payload):
    response = client.get("/users", query_string={"id": payload}, headers=AUTH_HEADERS)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


# --- SQL injection regression coverage ------------------------------------

INJECTION_PAYLOADS = [
    "1 OR 1=1",
    "1 OR 1=1 --",
    "1' OR '1'='1",
    "1' OR '1'='1' --",
    "1' AND '1'='1",
    "1) OR (1=1",
    "1 AND 1=1",
    "1 OR TRUE",
    "1; SELECT * FROM users",
    "1; DROP TABLE users; --",
    "1 UNION SELECT id, name, email FROM users",
    "-1 UNION SELECT id, name, email FROM users",
    "1/**/OR/**/1=1",
    "1\nOR\n1=1",
    "0x31",
    "1.0",
    "1e3",
    "1%",
    "1\x00",
    "١ OR 1=1",
]


@pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
def test_injection_payloads_never_return_rows(client, payload):
    response = client.get("/users", query_string={"id": payload}, headers=AUTH_HEADERS)

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}
    body = response.get_data(as_text=True)
    assert "alice" not in body
    assert "bob" not in body


@pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
def test_injection_payloads_from_unauthenticated_callers_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 401
    assert response.get_json() == {"error": "unauthorized"}
    body = response.get_data(as_text=True)
    assert "alice" not in body
    assert "bob" not in body


def test_injection_attempts_leave_database_intact(client):
    for payload in INJECTION_PAYLOADS:
        client.get("/users", query_string={"id": payload}, headers=AUTH_HEADERS)
        client.get("/users", query_string={"id": payload})

    response = client.get("/users?id=2", headers=AUTH_HEADERS)

    assert response.status_code == 200
    assert response.get_json() == [[2, "bob", "bob@example.com"]]
