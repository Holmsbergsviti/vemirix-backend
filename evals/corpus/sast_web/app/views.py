"""Flask views for the document service. Every handler here is reachable by an
authenticated customer; none of the inputs are trusted."""
import os
import pickle
import sqlite3

import jwt
import requests
import yaml
from flask import Flask, request, send_file

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


@app.post("/import")
def import_settings():
    settings = yaml.load(request.data)
    return {"keys": sorted(settings)}


@app.post("/session/restore")
def restore_session():
    state = pickle.loads(request.get_data())
    return {"restored": bool(state)}


@app.get("/search")
def search():
    db = sqlite3.connect("/srv/docs.db")
    name = request.args["q"]
    rows = db.execute("SELECT id, title FROM docs WHERE title = '%s'" % name).fetchall()
    return {"rows": rows}


@app.get("/preview")
def preview():
    # Fetches whatever URL the customer supplies, from inside the VPC.
    resp = requests.get(request.args["url"], timeout=5)
    return resp.text


@app.get("/download")
def download():
    return send_file(os.path.join(UPLOAD_DIR, request.args["name"]))


@app.get("/whoami")
def whoami():
    claims = jwt.decode(
        request.headers["Authorization"].removeprefix("Bearer "),
        options={"verify_signature": False},
    )
    return {"user": claims["sub"]}


if __name__ == "__main__":
    app.run(debug=True)
