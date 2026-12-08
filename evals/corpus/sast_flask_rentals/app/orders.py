from flask import Blueprint, abort, g, render_template

from .auth import login_required
from .db import get_db

bp = Blueprint("orders", __name__)


@bp.route("/orders")
@login_required
def mine():
    rows = get_db().execute("SELECT * FROM orders WHERE buyer_id = ?", (g.user["id"],)).fetchall()
    return render_template("orders/list.html", orders=rows)


@bp.route("/orders/<int:order_id>")
@login_required
def detail(order_id):
    order = get_db().execute(
        "SELECT o.*, u.email AS buyer_email, u.address AS buyer_address"
        " FROM orders o JOIN users u ON u.id = o.buyer_id WHERE o.id = ?",
        (order_id,),
    ).fetchone()
    if order is None:
        abort(404)
    is_buyer = order["buyer_id"] == g.user["id"]
    return render_template("orders/detail.html", order=order, is_buyer=is_buyer)


@bp.route("/orders/<int:order_id>/receipt")
@login_required
def receipt(order_id):
    order = get_db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order is None or order["buyer_id"] != g.user["id"]:
        abort(404)
    return render_template("orders/receipt.html", order=order)


@bp.route("/listings/<int:listing_id>")
def listing(listing_id):
    row = get_db().execute("SELECT * FROM listings WHERE id = ?", (listing_id,)).fetchone()
    return render_template("listing.html", listing=row)
