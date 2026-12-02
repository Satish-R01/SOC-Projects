"""Loads config.yaml. I keep every threshold there so I can tune it without touching code."""
import os

import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        return yaml.safe_load(f)
