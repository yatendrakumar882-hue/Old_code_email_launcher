import json
import re
import smtplib
from flask import Flask, jsonify, request

app = Flask(__name__)
application = app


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


def connect_smtp(user, pwd):
    server = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)
    server.ehlo()
    server.starttls()
    server.ehlo()
    server.login(user, pwd)
    return server


@app.route("/", methods=["POST", "OPTIONS"])
@app.route("/api/verify", methods=["POST", "OPTIONS"])
def handle_verify():
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200

    data = get_payload()
    user = str(data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())

    if not user or not pwd:
        return jsonify({"success": False, "message": "Credentials required"}), 400

    try:
        conn = connect_smtp(user, pwd)
        conn.quit()
        return jsonify({"success": True, "message": "SMTP verified successfully"}), 200
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc) or "SMTP Auth Failed"}), 401
