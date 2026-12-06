import json
import os
from flask import Flask, jsonify, request

app = Flask(__name__)
application = app

SITE_PASSWORD = (os.environ.get("SITE_PASSWORD") or "Y##").strip()


def get_payload():
    data = request.get_json(silent=True)
    if isinstance(data, dict) and data:
        return data
    raw = request.get_data(as_text=True) or ""
    if raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    if request.form:
        return dict(request.form)
    return {}


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/auth", methods=["GET", "POST", "OPTIONS"])
def handle_auth():
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200
    data = get_payload()
    entered = str(data.get("password") or "").strip()
    if not entered:
        return jsonify({"success": False, "message": "Password required"}), 400
    if entered == SITE_PASSWORD:
        return jsonify({"success": True, "message": "Authorized"}), 200
    return jsonify({"success": False, "message": "Unauthorized Password"}), 401
