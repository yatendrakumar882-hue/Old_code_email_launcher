import json
import os
import sys
from flask import Flask, Response, jsonify, request, stream_with_context

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

try:
    from api.auth import verify_session_token
    from api.verify import iter_send_events, prepare_send_context
except Exception:
    from auth import verify_session_token
    from verify import iter_send_events, prepare_send_context

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/send_stream", methods=["GET", "POST", "OPTIONS"])
def send_stream_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200

    if not verify_session_token(request):
        return jsonify({"success": False, "message": "Session expired. Please log in again."}), 401

    data = request.get_json(silent=True) or {}
    ctx, err = prepare_send_context(data)
    if err:
        return jsonify({"success": False, "message": err[0]}), err[1]

    if ctx["mode"] != "send":
        return jsonify({"success": False, "message": "No recipients provided."}), 400

    def generate():
        for event in iter_send_events(ctx):
            yield json.dumps(event, separators=(",", ":")) + "\n"

    return Response(
        stream_with_context(generate()),
        status=200,
        mimetype="application/x-ndjson",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
        },
    )
