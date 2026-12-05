import os
import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["_baseline"] = {(u.lower(), h.lower()) for u, h in cfg.get("baseline_pairs", [])}
    cfg["_tier0"] = {h.lower() for h in cfg.get("tier0_hosts", [])}
    cfg["_priv"] = {u.lower() for u in cfg.get("privileged_users", [])}
    return cfg
