"""Correctly written equivalents of the genuine findings."""
import subprocess

from sqlalchemy import text


def find_invoices(session, customer_id):
    return session.execute(
        text("SELECT * FROM invoices WHERE customer_id = :cid"),
        {"cid": customer_id},
    ).fetchall()


def export_report(src, dest):
    subprocess.run(["wkhtmltopdf", src, dest])
