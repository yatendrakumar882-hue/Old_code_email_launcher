from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/api/config")
@app.get("/")
def get_config():
    return jsonify({"turnstileEnabled": False}), 200
