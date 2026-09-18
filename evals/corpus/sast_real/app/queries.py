"""Data access layer with genuine injection and command-execution flaws."""
import subprocess

from sqlalchemy import text


def find_invoices(session, customer_id: str):
    # SQL built by string interpolation from a request parameter.
    query = f"SELECT * FROM invoices WHERE customer_id = '{customer_id}'"
    return session.execute(text(query)).fetchall()


def export_report(src: str, dest: str):
    # Shell string built from caller-supplied paths.
    subprocess.run(f"wkhtmltopdf {src} {dest}", shell=True)


def purge_cache(name: str):
    import os
    os.system("rm -rf /var/cache/" + name)
