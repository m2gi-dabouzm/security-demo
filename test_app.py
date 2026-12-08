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


class _RecordingCursor:
    def __init__(self, cursor, statements):
        self._cursor = cursor
        self._statements = statements

    def execute(self, sql, parameters=()):
        self._statements.append((sql, parameters))
        return self._cursor.execute(sql, parameters)

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _RecordingConnection:
    def __init__(self, connection, statements):
        self._connection = connection
        self._statements = statements

    def cursor(self):
        return _RecordingCursor(self._connection.cursor(), self._statements)

    def __getattr__(self, name):
        return getattr(self._connection, name)


@pytest.fixture
def sql_statements(client, monkeypatch):
    statements = []
    real_connect = app_module.sqlite3.connect

    def recording_connect(*args, **kwargs):
        return _RecordingConnection(real_connect(*args, **kwargs), statements)

    monkeypatch.setattr(app_module.sqlite3, "connect", recording_connect)
    return statements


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


def test_user_id_is_bound_as_a_query_parameter(client, sql_statements):
    response = client.get("/users?id=1")

    assert response.status_code == 200
    assert sql_statements == [("SELECT * FROM users WHERE id = ?", (1,))]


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
def test_injection_payloads_never_reach_the_database(
    client, sql_statements, payload
):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert sql_statements == []


@pytest.mark.parametrize(
    "payload",
    [" 1 ", " 1", "1 ", "+1", "1_0", "0x1", "\u0661", "\uff11", "1\n", "\x001"],
)
def test_non_canonical_ids_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize(
    "payload", [str(2**63), str(-(2**63) - 1), "9" * 19, "9" * 100]
)
def test_out_of_range_ids_are_rejected_without_server_error(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize("payload", [str(2**63 - 1), str(-(2**63))])
def test_int64_boundary_ids_are_accepted(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 200
    assert response.get_json() == []
