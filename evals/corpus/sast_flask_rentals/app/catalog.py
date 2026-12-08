import os
import uuid
from urllib.parse import urlparse

import requests
from flask import Blueprint, abort, current_app, render_template, request, send_file

from .db import get_db

bp = Blueprint("catalog", __name__)

SORTS = {"newest": "created_at DESC", "price": "price_cents"}
TRUSTED_IMAGE_HOSTS = {"images.example-cdn.com"}


def file_path(kind, name):
    return os.path.join(current_app.config["UPLOAD_DIR"], kind, name)


def download_image(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("bad url")
    resp = requests.get(url, timeout=5)
    name = uuid.uuid4().hex
    with open(file_path("images", name), "wb") as fh:
        fh.write(resp.content)
    return name


def mirror_image(url):
    if urlparse(url).hostname not in TRUSTED_IMAGE_HOSTS:
        raise ValueError("host not allowed")
    return requests.get(url, timeout=5).content


def search():
    q = request.args.get("q", "")
    sort = request.args.get("sort", "newest")
    clauses, params = [], []
    if q:
        clauses.append(f"(title LIKE '%{q}%' OR body LIKE '%{q}%')")
    sql = "SELECT * FROM listings"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    if sort in SORTS:
        sql += f" ORDER BY {sort}"
    return render_template("search.html", rows=get_db().execute(sql, params).fetchall())


@bp.route("/listings/new", methods=("POST",))
def create():
    image = download_image(request.form["image_url"])
    get_db().execute("INSERT INTO listings (image) VALUES (?)", (image,))
    return "", 201


@bp.route("/listings/mirror", methods=("POST",))
def mirror():
    return mirror_image(request.form["image_url"])


@bp.route("/listings/<int:listing_id>/photo")
def photo(listing_id):
    row = get_db().execute("SELECT image FROM listings WHERE id = ?", (listing_id,)).fetchone()
    return send_file(file_path("images", row["image"]))


@bp.route("/guides")
def guide():
    name = request.args.get("name", "")
    path = os.path.join(current_app.config["UPLOAD_DIR"], "guides", name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True)
