from flask import Flask, jsonify

app = Flask(__name__)
application = app


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/config", methods=["GET", "POST", "OPTIONS"])
def handle_config():
    return jsonify({
        "turnstileSiteKey": "auto",
        "turnstileEnabled": False,
    }), 200
