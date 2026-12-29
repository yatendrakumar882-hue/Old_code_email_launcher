from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/config", methods=["GET", "POST", "OPTIONS"])
def config_handler():
    return jsonify({
        "turnstileEnabled": False,
        "turnstileSiteKey": "",
    }), 200
