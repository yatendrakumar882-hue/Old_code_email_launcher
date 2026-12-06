import re
import smtplib
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/send_stream", methods=["GET", "POST", "OPTIONS"])
def send_stream_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200
    data = request.get_json(silent=True) or {}
    user = str(data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())
    if not user or not pwd:
        return jsonify({"success": False, "message": "Credentials required"}), 400
    try:
        server = smtplib.SMTP("smtp.gmail.com", 587, timeout=25)
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(user, pwd)
        server.quit()
        return jsonify({"success": True, "sent": 0, "failed": 0}), 200
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc) or "SMTP failed"}), 401
