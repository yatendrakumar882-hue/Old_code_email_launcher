from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/stop", methods=["GET", "POST", "OPTIONS"])
def stop_handler():
    return jsonify({"success": True, "stopped": True}), 200
