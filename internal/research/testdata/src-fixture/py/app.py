import os
import pickle
from flask import Flask, render_template
import requests

app = Flask(__name__)
DEFAULT_TIMEOUT = 5


class UserStore:
    def __init__(self):
        self.items = {}

    def find_user(self, user_id):
        cursor.execute("SELECT * FROM users WHERE id = " + user_id)
        return self.items.get(user_id)


def get_user(user_id):
    return str(user_id)


@app.route("/users/<user_id>")
def user_profile(user_id):
    return get_user(user_id)


@app.route("/login", methods=["POST"])
@login_required
def login():
    return render_template("login.html")


@app.get("/fetch")
def fetch_remote():
    target = "http://example.invalid/" + os.environ.get("TARGET", "")
    return requests.get(target).text


def load_state(blob):
    return pickle.loads(blob)
