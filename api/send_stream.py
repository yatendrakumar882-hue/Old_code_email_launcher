from flask import Flask, jsonify, request
from api.verify import verify_and_send

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/send_stream", methods=["GET", "POST", "OPTIONS"])
def send_stream_route():
    if request.method == "GET":
        return jsonify({"success": True, "status": "ok"}), 200
    return verify_and_send()
