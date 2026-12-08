import sqlite3

import pytest

import app as app_module

TEST_API_KEY = "test-api-key"


class _AuthenticatedClient:
    """Test client that sends the API key unless a test overrides it."""

    def __init__(self, client, headers):
        self._client = client
        self._headers = headers

    def get(self, *args, **kwargs):
        headers = dict(self._headers)
        headers.update(kwargs.pop("headers", None) or {})
        return self._client.get(*args, headers=headers, **kwargs)

    def __getattr__(self, name):
        return getattr(self._client, name)


class _RecordingCursor:
    def __init__(self, cursor, statements):
        self._cursor = cursor
        self._statements = statements

    def execute(self, sql, params=()):
        self._statements.append((sql, params))
        return self._cursor.execute(sql, params)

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
    return str(path)


@pytest.fixture
def flask_client(db_path, monkeypatch):
    monkeypatch.setattr(app_module, "DB_PATH", db_path)
    monkeypatch.setattr(app_module, "API_KEY", TEST_API_KEY)
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


@pytest.fixture
def client(flask_client):
    return _AuthenticatedClient(flask_client, {"X-API-Key": TEST_API_KEY})


@pytest.fixture
def executed_statements(flask_client, monkeypatch):
    statements = []
    real_connect = sqlite3.connect

    def connect(path, *args, **kwargs):
        return _RecordingConnection(real_connect(path, *args, **kwargs), statements)

    monkeypatch.setattr(app_module.sqlite3, "connect", connect)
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


@pytest.mark.parametrize(
    "payload",
    [
        "1_0",  # int("1_0") == 10
        " 1",
        "1 ",
        "\t1",
        "1\n",
        "+1",
        "0x1",
        "\u0661",  # Arabic-Indic digit one
        "\uff11",  # fullwidth digit one
        "--1",
        "- 1",
    ],
)
def test_non_canonical_integer_forms_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id must be an integer"}


@pytest.mark.parametrize(
    "payload",
    [
        str(app_module.SQLITE_INT_MAX + 1),
        str(app_module.SQLITE_INT_MIN - 1),
        "9" * 19,
    ],
)
def test_out_of_range_ids_are_rejected(client, payload):
    response = client.get("/users", query_string={"id": payload})

    assert response.status_code == 400
    assert response.get_json() == {"error": "id is out of range"}


def test_missing_id_is_rejected(client):
    response = client.get("/users")

    assert response.status_code == 400
    assert response.get_json() == {"error": "id query parameter is required"}


def test_query_binds_id_as_data(flask_client, executed_statements):
    flask_client.get("/users?id=1", headers={"X-API-Key": TEST_API_KEY})

    assert executed_statements == [("SELECT * FROM users WHERE id = ?", (1,))]


@pytest.mark.parametrize(
    "payload", ["1 OR 1=1", "1; DROP TABLE users; --", "' OR '1'='1"]
)
def test_injection_payload_never_reaches_sql(
    flask_client, executed_statements, payload
):
    flask_client.get(
        "/users", query_string={"id": payload}, headers={"X-API-Key": TEST_API_KEY}
    )

    assert executed_statements == []


def test_unauthenticated_request_is_rejected(flask_client):
    response = flask_client.get("/users?id=1")

    assert response.status_code == 401
    assert response.get_json() == {"error": "authentication required"}


def test_wrong_api_key_is_rejected(flask_client):
    response = flask_client.get("/users?id=1", headers={"X-API-Key": "not-the-key"})

    assert response.status_code == 401
    assert response.get_json() == {"error": "authentication required"}


def test_empty_api_key_is_rejected(flask_client):
    response = flask_client.get("/users?id=1", headers={"X-API-Key": ""})

    assert response.status_code == 401
    assert response.get_json() == {"error": "authentication required"}


def test_unconfigured_api_key_fails_closed(flask_client, monkeypatch):
    monkeypatch.setattr(app_module, "API_KEY", None)

    response = flask_client.get("/users?id=1", headers={"X-API-Key": TEST_API_KEY})

    assert response.status_code == 401
    assert response.get_json() == {"error": "authentication required"}


def test_unauthenticated_request_does_not_query_database(
    flask_client, executed_statements
):
    response = flask_client.get("/users", query_string={"id": "1 OR 1=1"})

    assert response.status_code == 401
    assert executed_statements == []


def test_unauthenticated_request_does_not_leak_user_data(flask_client):
    response = flask_client.get("/users?id=1")

    assert response.status_code == 401
    assert b"alice@example.com" not in response.data
