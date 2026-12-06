from flask import Flask, jsonify, request

app = Flask(__name__)
application = app

STOP_STATE = {"stop_requested": False}


@app.route("/", methods=["POST", "OPTIONS"])
@app.route("/api/stop", methods=["POST", "OPTIONS"])
def handle_stop():
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200
    STOP_STATE["stop_requested"] = True
    return jsonify({"success": True, "message": "Sending process stopped"})
