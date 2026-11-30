"""Load the YAML or JSON config with rules and thresholds."""
import json
import os

import yaml

DEFAULT_CONFIG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load_config(path=None):
    path = path or DEFAULT_CONFIG
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh) if path.endswith(".json") else yaml.safe_load(fh)
    for key in ("parent_child_rules", "cmdline_rules", "thresholds", "severity_weights"):
        if key not in data:
            raise ValueError("config is missing: " + key)
    return data
