import os
import sys
from flask import Flask, jsonify, request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

try:
    from api.auth import verify_session_token
except Exception:
    from auth import verify_session_token

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/stop", methods=["GET", "POST", "OPTIONS"])
def stop_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200
    if not verify_session_token(request):
        return jsonify({"success": False, "message": "Unauthorized"}), 401
    return jsonify({"success": True, "stopped": True}), 200
