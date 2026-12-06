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
    return dict(request.form) if request.form else {}


def connect_smtp(user, pwd):
    s = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)
    s.ehlo()
    s.starttls()
    s.ehlo()
    s.login(user, pwd)
    return s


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
        c = connect_smtp(user, pwd)
        c.quit()
        return jsonify({"success": True, "message": "SMTP verified successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e) or "SMTP Auth Failed"}), 401
