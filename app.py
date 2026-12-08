from flask import Flask, request, jsonify
import hmac
import os
import re
import sqlite3

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")
API_KEY = os.environ.get("USERS_API_KEY")

SQLITE_INT_MIN = -(2**63)
SQLITE_INT_MAX = 2**63 - 1

USER_ID_PATTERN = re.compile(r"-?[0-9]{1,19}")


def _is_authenticated():
    # Fail closed: an unset key disables the endpoint instead of opening it.
    if not API_KEY:
        return False
    provided = request.headers.get("X-API-Key")
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), API_KEY.encode("utf-8"))


def _parse_user_id(raw):
    if raw is None:
        return None, "id query parameter is required"
    if not USER_ID_PATTERN.fullmatch(raw):
        return None, "id must be an integer"
    user_id = int(raw)
    if not SQLITE_INT_MIN <= user_id <= SQLITE_INT_MAX:
        return None, "id is out of range"
    return user_id, None


@app.route("/users")
def get_user():
    if not _is_authenticated():
        return jsonify({"error": "authentication required"}), 401

    user_id, error = _parse_user_id(request.args.get("id"))
    if error is not None:
        return jsonify({"error": error}), 400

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
