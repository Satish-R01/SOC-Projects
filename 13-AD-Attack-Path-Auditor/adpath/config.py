import yaml
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "config.yaml"


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        return yaml.safe_load(f)
