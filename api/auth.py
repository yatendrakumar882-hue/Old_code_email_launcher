import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from flask import Flask, jsonify, make_response, request

app = Flask(__name__)

SESSION_TTL_SECONDS = 12 * 60 * 60  # 12 hours
COOKIE_NAME = "smc_session"


def get_expected_password():
    return (
        os.environ.get("SITE_PASSWORD")
        or os.environ.get("APP_PASSWORD")
        or os.environ.get("CONSOLE_PASSWORD")
        or os.environ.get("AUTH_PASSWORD")
        or ""
    ).strip()


def get_session_secret():
    secret = (os.environ.get("SESSION_SECRET") or "").strip()
    if secret:
        return secret.encode("utf-8")
    pw = get_expected_password()
    if not pw:
        return b""
    return hashlib.sha256(f"smc-session-v1:{pw}".encode("utf-8")).digest()


def create_session_token():
    secret = get_session_secret()
    if not secret:
        return ""
    now = int(time.time())
    payload = json.dumps({"ok": True, "iat": now, "exp": now + SESSION_TTL_SECONDS}, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_token_string(token):
    if not token or "." not in token:
        return False
    secret = get_session_secret()
    if not secret:
        return False
    parts = token.strip().split(".", 1)
    if len(parts) != 2:
        return False
    payload_b64, sig = parts
    expected_sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False
    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not payload.get("ok"):
            return False
        if int(payload.get("exp", 0)) < int(time.time()):
            return False
        return True
    except Exception:
        return False


def verify_session_token(req):
    auth_header = (req.headers.get("Authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if verify_token_string(token):
            return True
    header_token = (req.headers.get("X-Session-Token") or "").strip()
    if header_token and verify_token_string(header_token):
        return True
    cookie_token = (req.cookies.get(COOKIE_NAME) or "").strip()
    if cookie_token and verify_token_string(cookie_token):
        return True
    return False


def verify_turnstile(token, remote_ip=""):
    site_key = (os.environ.get("TURNSTILE_SITE_KEY") or "").strip()
    secret_key = (os.environ.get("TURNSTILE_SECRET_KEY") or "").strip()
    if not (site_key and secret_key):
        return True, ""
    if not token:
        return False, "Please complete the security check."
    try:
        form_data = urllib.parse.urlencode({
            "secret": secret_key,
            "response": token,
            "remoteip": remote_ip or "",
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=form_data,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        if result.get("success"):
            return True, ""
        return False, "Security check failed. Please retry."
    except Exception:
        return False, "Could not verify security check."


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/auth", methods=["GET", "POST", "OPTIONS"])
def auth_handler():
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200

    if request.method == "GET":
        return jsonify({"success": True, "authenticated": verify_session_token(request)}), 200

    data = request.get_json(silent=True) or {}
    expected = get_expected_password()
    if not expected:
        return jsonify({
            "success": False,
            "message": "SITE_PASSWORD is not set in Vercel Environment Variables.",
        }), 500

    if data.get("action") == "logout":
        resp = make_response(jsonify({"success": True}), 200)
        resp.set_cookie(COOKIE_NAME, "", max_age=0, httponly=True, samesite="Lax", secure=request.is_secure)
        return resp

    turnstile_token = str(data.get("turnstileToken") or "").strip()
    remote_ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
    ts_ok, ts_err = verify_turnstile(turnstile_token, remote_ip)
    if not ts_ok:
        return jsonify({"success": False, "message": ts_err}), 403

    entered = str(data.get("password") or "").strip()
    if entered and hmac.compare_digest(entered.encode("utf-8"), expected.encode("utf-8")):
        token = create_session_token()
        resp = make_response(jsonify({"success": True, "token": token}), 200)
        resp.set_cookie(
            COOKIE_NAME,
            token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure or (request.headers.get("X-Forwarded-Proto") == "https"),
        )
        return resp

    return jsonify({"success": False, "message": "Incorrect password"}), 401
