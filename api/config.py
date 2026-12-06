import os
from flask import Flask, jsonify

app = Flask(__name__)
application = app

TURNSTILE_SITE_KEY = (
    os.environ.get("TURNSTILE_SITE_KEY") or "1x00000000000000000000AA"
).strip()
TURNSTILE_SECRET_KEY = (
    os.environ.get("TURNSTILE_SECRET_KEY")
    or "1x0000000000000000000000000000000AA"
).strip()


def is_dummy_turnstile():
    return (
        not TURNSTILE_SECRET_KEY
        or TURNSTILE_SECRET_KEY.startswith("1x0000000000000000000000000000000AA")
        or TURNSTILE_SITE_KEY.startswith("1x00000000000000000000AA")
    )


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/config", methods=["GET", "POST", "OPTIONS"])
def handle_config():
    return jsonify({
        "turnstileSiteKey": TURNSTILE_SITE_KEY,
        "turnstileEnabled": not is_dummy_turnstile(),
    })
