import re
import smtplib
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/verify", methods=["GET", "POST", "OPTIONS"])
def verify_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200

    data = request.get_json(silent=True) or {}
    user = str(data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())

    if not user or not pwd:
        return jsonify({"success": False, "message": "Email and App Password required"}), 400

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587, timeout=20)
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(user, pwd)
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc) or "SMTP login failed"}), 401

    rec_list = data.get("recipients")
    if isinstance(rec_list, list) and rec_list:
        sender_name = re.sub(r'["\r\n]', "", str(data.get("senderName") or "").strip())
        subject = re.sub(r"[\r\n]+", " ", str(data.get("subject") or "Hello")).strip()
        body = str(data.get("messageBody") or "")
        from_addr = f'"{sender_name}" <{user}>' if sender_name else user

        sent = 0
        failed = 0
        for raw in rec_list:
            to_addr = str(raw or "").strip().lower()
            if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$", to_addr):
                failed += 1
                continue
            msg = (
                f"From: {from_addr}\r\n"
                f"To: {to_addr}\r\n"
                f"Subject: {subject}\r\n"
                f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                f"{body}"
            )
            try:
                server.sendmail(user, [to_addr], msg.encode("utf-8"))
                sent += 1
            except Exception:
                failed += 1

        try:
            server.quit()
        except Exception:
            pass

        return jsonify({"success": True, "sent": sent, "failed": failed}), 200

    try:
        server.quit()
    except Exception:
        pass
    return jsonify({"success": True, "message": "SMTP verified"}), 200
