import hmac
import os
import re
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")
TOKEN_ENV_VAR = "USERS_API_TOKEN"

# Canonical signed decimal only. int() alone is too permissive: it also accepts
# whitespace, underscores ("1_0" == 10) and non-ASCII digits, which lets a caller
# address a different row than the literal value suggests.
USER_ID_PATTERN = re.compile(r"[+-]?[0-9]{1,19}")
SQLITE_MAX_INTEGER = 2**63 - 1


def _authorization_error():
    """Return an error response unless the caller presents the API token."""
    expected = os.environ.get(TOKEN_ENV_VAR)
    if not expected:
        # Fail closed: never serve user records when the credential is unset.
        return jsonify({"error": "service is not configured"}), 503

    provided = request.headers.get("X-API-Key") or ""
    if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        return jsonify({"error": "unauthorized"}), 401

    return None


@app.route("/users")
def get_user():
    error = _authorization_error()
    if error is not None:
        return error

    raw_user_id = request.args.get("id")

    if raw_user_id is None:
        return jsonify({"error": "id query parameter is required"}), 400

    if not USER_ID_PATTERN.fullmatch(raw_user_id):
        return jsonify({"error": "id must be an integer"}), 400

    user_id = int(raw_user_id)
    if abs(user_id) > SQLITE_MAX_INTEGER:
        return jsonify({"error": "id must be an integer"}), 400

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
