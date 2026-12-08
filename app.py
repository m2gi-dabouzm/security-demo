import hmac
import os
import re
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")
API_TOKEN_ENV = "USERS_API_TOKEN"

SQLITE_INT_MIN = -(2**63)
SQLITE_INT_MAX = 2**63 - 1
USER_ID_RE = re.compile(r"-?[0-9]{1,19}")


def _presented_token():
    token = request.headers.get("X-API-Key")
    if token:
        return token

    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        return value.strip()
    return ""


def _authorization_error():
    expected = os.environ.get(API_TOKEN_ENV, "")
    if not expected:
        return jsonify({"error": "authentication is not configured"}), 503

    presented = _presented_token().encode("utf-8")
    if not hmac.compare_digest(presented, expected.encode("utf-8")):
        return jsonify({"error": "unauthorized"}), 401
    return None


def _parse_user_id(raw):
    if raw is None:
        return None, (jsonify({"error": "id query parameter is required"}), 400)

    if not USER_ID_RE.fullmatch(raw):
        return None, (jsonify({"error": "id must be an integer"}), 400)

    user_id = int(raw)
    if not SQLITE_INT_MIN <= user_id <= SQLITE_INT_MAX:
        return None, (jsonify({"error": "id is out of range"}), 400)
    return user_id, None


@app.route("/users")
def get_user():
    error = _authorization_error()
    if error is not None:
        return error

    user_id, error = _parse_user_id(request.args.get("id"))
    if error is not None:
        return error

    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        result = cursor.fetchall()
    finally:
        conn.close()

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1")
