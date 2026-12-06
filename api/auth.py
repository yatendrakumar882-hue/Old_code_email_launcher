import os
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/auth", methods=["GET", "POST", "OPTIONS"])
def auth_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200

    data = request.get_json(silent=True) or {}
    entered = str(data.get("password") or "").strip()
    expected = (
        os.environ.get("APP_PASSWORD")
        or os.environ.get("CONSOLE_PASSWORD")
        or os.environ.get("AUTH_PASSWORD")
        or "admin123"
    ).strip()

    if entered and entered == expected:
        return jsonify({"success": True}), 200

    return jsonify({"success": False, "message": "Incorrect password"}), 401
