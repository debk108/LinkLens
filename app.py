
from flask import Flask, request, jsonify, render_template
from analyzer import analyze_url
from message_parser import analyze_message

app = Flask(__name__)


# Home route
@app.route("/")
def home():
    return render_template("index.html")


# Analysis API
@app.route("/analyze", methods=["POST"])
def analyze():

    # Read JSON input
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "Invalid JSON input"
        }), 400

    if "input" not in data:
        return jsonify({
            "error": "No input provided"
        }), 400

    # Validate input type
    if not isinstance(data["input"], str):
        return jsonify({
            "error": "Input must be text"
        }), 400

    user_input = data["input"].strip()

    if not user_input:
        return jsonify({
            "error": "Input cannot be empty"
        }), 400

    # Determine input type
    if " " not in user_input and "." in user_input:
        result = analyze_url(user_input)
    else:
        result = analyze_message(user_input)

    return jsonify(result)


# Run Flask application
if __name__ == "__main__":
    app.run(debug=True)
