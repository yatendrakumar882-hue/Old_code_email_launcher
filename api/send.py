import os
import sys
from flask import Flask, jsonify, request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

try:
    from api.auth import verify_session_token
    from api.verify import verify_and_send
except Exception:
    from auth import verify_session_token
    from verify import verify_and_send

app = Flask(__name__)


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/send", methods=["GET", "POST", "OPTIONS"])
def send_handler():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200
    if not verify_session_token(request):
        return jsonify({"success": False, "message": "Session expired. Please log in again."}), 401
    return verify_and_send()
