import sqlite3

import pytest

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


# Regression coverage for "Unauthenticated SQL injection in /users user lookup".
# The endpoint takes no credentials, so every payload below is reachable by an
# anonymous caller and must be rejected before it can influence the query.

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
]


@pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
def test_injection_payloads_never_return_rows(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}
    body = response.get_data(as_text=True)
    assert "alice" not in body
    assert "bob" not in body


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
        "١ OR 1=1",  # non-ASCII digit with SQL
    ],
)
def test_non_canonical_integer_forms_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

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
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


def test_maximum_sqlite_integer_is_accepted(client):
    response = client.get("/users?id=9223372036854775807")

    assert response.status_code == 200
    assert response.get_json() == []


def test_signed_canonical_ids_still_work(client):
    assert client.get("/users?id=%2B1").get_json() == [
        [1, "alice", "alice@example.com"]
    ]
    assert client.get("/users?id=-1").get_json() == []


def test_injection_attempts_leave_database_intact(client):
    for payload in INJECTION_PAYLOADS:
        client.get("/users", query_string={"id": payload})

    response = client.get("/users?id=1")

    assert response.status_code == 200
    assert response.get_json() == [[1, "alice", "alice@example.com"]]

