import os
import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        c = yaml.safe_load(f) or {}
    for k in ("web_parents", "shell_images", "allowed_children", "script_ext", "upload_paths", "deploy_users",
              "webroots", "probe_names", "recon_words", "download_words", "persist_words"):
        c[k] = [str(x).lower() for x in c.get(k, [])]
    c.setdefault("window_minutes", 30)
    c.setdefault("repeat_hits", 8)
    c.setdefault("severity_points", {"low": 5, "medium": 15, "high": 30, "critical": 45})
    return c
