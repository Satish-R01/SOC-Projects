"""Loads the YAML rules file."""
import os
import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load_config(path=None):
    path = path or DEFAULT
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    for key in ("severity_weights", "command_patterns", "mitre_by_kind"):
        if key not in cfg:
            raise ValueError("config is missing '%s'" % key)
    return cfg
