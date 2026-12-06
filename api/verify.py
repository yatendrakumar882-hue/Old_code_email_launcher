import json
import os
import re
import smtplib
import urllib.parse
import urllib.request
from flask import Flask, jsonify, request

app = Flask(__name__)
application = app

TURNSTILE_SITE_KEY = (
    os.environ.get("TURNSTILE_SITE_KEY") or "1x00000000000000000000AA"
).strip()
TURNSTILE_SECRET_KEY = (
    os.environ.get("TURNSTILE_SECRET_KEY")
    or "1x0000000000000000000000000000000AA"
).strip()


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


def is_dummy_turnstile():
    return (
        not TURNSTILE_SECRET_KEY
        or TURNSTILE_SECRET_KEY.startswith("1x0000000000000000000000000000000AA")
        or TURNSTILE_SITE_KEY.startswith("1x00000000000000000000AA")
    )


def verify_turnstile(token, remote_ip):
    if is_dummy_turnstile():
        return True
    if not token:
        return False
    try:
        data = {"secret": TURNSTILE_SECRET_KEY, "response": str(token).strip()}
        if remote_ip:
            data["remoteip"] = str(remote_ip).split(",")[0].strip()
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=urllib.parse.urlencode(data).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            out = json.loads(resp.read().decode("utf-8"))
        return bool(out.get("success"))
    except Exception:
        return False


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
    cf = data.get("cfToken")
    ip = request.headers.get("x-forwarded-for") or request.remote_addr
    if not user or not pwd:
        return jsonify({"success": False, "message": "Credentials required"}), 400
    if not is_dummy_turnstile() and not verify_turnstile(cf, ip):
        return jsonify({"success": False, "message": "Security Verification Failed"}), 403
    try:
        c = connect_smtp(user, pwd)
        c.quit()
        return jsonify({"success": True, "message": "SMTP verified successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e) or "SMTP Auth Failed"}), 401
