from flask import Flask, request
import pickle
import subprocess

app = Flask(__name__)


@app.get("/search")
def search():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = '%s'" % q)
    return "ok"


@app.post("/run")
@require_auth
def run_cmd():
    arg = request.args.get("cmd")
    subprocess.run("echo " + arg, shell=True)
    return "ok"


@app.get("/safe")
def safe():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = ?", (q,))
    return "ok"


def unreachable_deserialize():
    payload = request.args.get("d")
    return pickle.loads(payload)
