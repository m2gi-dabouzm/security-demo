from flask import Flask, request, jsonify
import os
import re
import sqlite3

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")

# Canonical signed decimal only. int() alone is too permissive: it also accepts
# whitespace, underscores ("1_0" == 10) and non-ASCII digits, which allows the
# caller to address a different row than the literal value suggests.
USER_ID_PATTERN = re.compile(r"[+-]?[0-9]{1,19}")
SQLITE_MAX_INTEGER = 2**63 - 1


@app.route("/users")
def get_user():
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
