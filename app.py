from flask import Flask, request, jsonify
import os
import re
import sqlite3

app = Flask(__name__)

DB_PATH = os.environ.get("USERS_DB", "users.db")

# SQLite stores INTEGER as signed 64-bit. Larger Python ints cannot be bound as
# parameters and raise OverflowError instead of matching a row.
SQLITE_INT_MIN = -(2**63)
SQLITE_INT_MAX = 2**63 - 1

# Accept only canonical ASCII decimal ids. int() also accepts "1_0", " 1 ",
# "+1" and non-ASCII digits, which can address a different row than the literal
# value suggests, and raises ValueError on very long digit strings.
USER_ID_PATTERN = re.compile(r"-?[0-9]{1,19}")


def _parse_user_id(raw):
    """Return (user_id, error_message); exactly one of the two is None."""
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
    user_id, error = _parse_user_id(request.args.get("id"))
    if error is not None:
        return jsonify({"error": error}), 400

    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.cursor()
        # The id is always bound as data and never interpolated into SQL.
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        result = cursor.fetchall()
    finally:
        conn.close()

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1")
