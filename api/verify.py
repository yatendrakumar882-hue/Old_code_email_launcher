import re
import smtplib
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/api/verify")
@app.post("/")
def verify_smtp():
    data = request.get_json(silent=True) or {}
    user = str(data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())

    if not user or not pwd:
        return jsonify({"success": False, "message": "Email and App Password required"}), 400

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587, timeout=25)
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(user, pwd)
        server.quit()
        return jsonify({"success": True, "message": "SMTP verified"}), 200
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc) or "SMTP login failed"}), 401
