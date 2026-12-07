from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

@app.route("/users")
def get_user():
    user_id = request.args.get("id")

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

    result = cursor.fetchall()
    conn.close()

    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1")
