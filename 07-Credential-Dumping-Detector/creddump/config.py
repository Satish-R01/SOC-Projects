import os
import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        c = yaml.safe_load(f) or {}
    c["allowed_lsass_readers"] = [x.lower() for x in c.get("allowed_lsass_readers", [])]
    c["suspicious_access_masks"] = [x.lower() for x in c.get("suspicious_access_masks", [])]
    c.setdefault("window_minutes", 30)
    c.setdefault("backup_admins", [])
    c.setdefault("domain_controllers", [])
    c.setdefault("severity_points", {"low": 5, "medium": 15, "high": 30, "critical": 45})
    return c
