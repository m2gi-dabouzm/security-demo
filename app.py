from flask import Flask, request, jsonify
import os
import re
import sqlite3

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")

# SQLite stores INTEGER values as signed 64-bit integers.
SQLITE_INT_MIN = -(2**63)
SQLITE_INT_MAX = 2**63 - 1
USER_ID_PATTERN = re.compile(r"-?[0-9]{1,19}")


def _parse_user_id(raw):
    """Return a canonical integer id, or None when raw is not a valid id."""
    if not isinstance(raw, str) or not USER_ID_PATTERN.fullmatch(raw):
        return None

    user_id = int(raw)
    if not SQLITE_INT_MIN <= user_id <= SQLITE_INT_MAX:
        return None
    return user_id


@app.route("/users")
def get_user():
    raw_id = request.args.get("id")

    if raw_id is None:
        return jsonify({"error": "id query parameter is required"}), 400

    user_id = _parse_user_id(raw_id)
    if user_id is None:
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
