from flask import Flask, render_template
app = Flask(__name__)

@app.route("/api/items")
def items():
    return []

@app.route("/api/users/<int:user_id>")
def user(user_id):
    return {}

@app.route("/api/python-only")
def python_only():
    return {}
