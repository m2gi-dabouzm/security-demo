from flask import Flask, request, jsonify
import os
import re
import sqlite3

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")

# SQLite INTEGER is a signed 64-bit value; larger values make sqlite3 raise
# OverflowError, which would surface as an unhandled 500.
MAX_USER_ID = 2**63 - 1

# int() also accepts signs, whitespace, underscores and non-ASCII digits, so
# match the canonical decimal form explicitly instead of relying on int().
USER_ID_PATTERN = re.compile(r"[0-9]{1,19}")


def parse_user_id(raw):
    if raw is None or not USER_ID_PATTERN.fullmatch(raw):
        return None
    user_id = int(raw)
    return user_id if user_id <= MAX_USER_ID else None


@app.route("/users")
def get_user():
    raw_user_id = request.args.get("id")

    if raw_user_id is None:
        return jsonify({"error": "id query parameter is required"}), 400

    user_id = parse_user_id(raw_user_id)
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
