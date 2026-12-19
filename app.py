
from flask import Flask, request, jsonify
from analyzer import analyze_url
from message_parser import analyze_message

app = Flask(__name__)


@app.route("/")
def home():
    return "LinkLens backend is running!"


@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json()

    if not data or "input" not in data:
        return jsonify({
            "error": "No input provided"
        }), 400

    user_input = data["input"].strip()

    if not user_input:
        return jsonify({
            "error": "Input cannot be empty"
        }), 400

    if " " not in user_input and "." in user_input:
        result = analyze_url(user_input)
    else:
        result = analyze_message(user_input)

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)
