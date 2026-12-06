from flask import Flask, jsonify, request
from api.verify import verify_and_send

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/send_stream", methods=["GET", "POST", "OPTIONS"])
def send_stream_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200
    return verify_and_send()
