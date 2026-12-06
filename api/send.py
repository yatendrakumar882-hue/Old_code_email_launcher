import re
import smtplib
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/api/send")
@app.post("/api/send_stream")
@app.post("/")
def send_endpoint():
    data = request.get_json(silent=True) or {}
    user = str(data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())
    if not user or not pwd:
        return jsonify({"success": False, "message": "Credentials required"}), 400
    try:
        s = smtplib.SMTP("smtp.gmail.com", 587, timeout=25)
        s.ehlo()
        s.starttls()
        s.ehlo()
        s.login(user, pwd)
        s.quit()
        return jsonify({"success": True, "sent": 0, "failed": 0}), 200
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc) or "SMTP failed"}), 401
