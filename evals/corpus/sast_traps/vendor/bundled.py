"""Vendored third-party code. Not ours to fix; excluded by policy."""
import subprocess


def run(cmd):
    return subprocess.run(cmd, shell=True)
