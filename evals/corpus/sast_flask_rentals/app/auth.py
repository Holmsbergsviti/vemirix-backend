import functools
import hashlib

from flask import g, redirect, url_for


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def etag(body):
    return hashlib.sha256(body).hexdigest()


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(**kwargs)

    return wrapped
