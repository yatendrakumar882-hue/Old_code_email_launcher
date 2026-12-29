import os
from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/config", methods=["GET", "POST", "OPTIONS"])
def config_handler():
    site_key = (os.environ.get("TURNSTILE_SITE_KEY") or "").strip()
    secret_key = (os.environ.get("TURNSTILE_SECRET_KEY") or "").strip()
    enabled = bool(site_key and secret_key)
    return jsonify({
        "turnstileEnabled": enabled,
        "turnstileSiteKey": site_key if enabled else "",
    }), 200
