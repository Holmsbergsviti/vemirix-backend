"""Code that looks like the findings in views.py but is not exploitable."""
import hashlib
import random
import xml.etree.ElementTree as ET

import yaml

AVATAR_COLOURS = ["#e57373", "#64b5f6", "#81c784", "#ffb74d"]


def avatar_colour() -> str:
    # Cosmetic choice of a placeholder avatar colour. Not a security decision.
    return random.choice(AVATAR_COLOURS)


def etag(body: bytes) -> str:
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def load_defaults(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def load_service_config() -> ET.Element:
    # The service's own config, baked into the image at build time.
    return ET.parse("/etc/docservice/config.xml").getroot()
