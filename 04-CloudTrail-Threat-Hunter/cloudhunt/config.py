"""Loads config.yaml. Every threshold and weight lives there so I can tune it without touching code."""
import os

import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    if not isinstance(cfg, dict) or "mitre" not in cfg:
        raise ValueError("config has no mitre section")
    return cfg
