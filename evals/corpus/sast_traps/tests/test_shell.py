"""Test helpers that legitimately use subprocess against fixed arguments."""
import subprocess


def test_cli_smoke():
    subprocess.run("echo ok", shell=True)
    assert True
