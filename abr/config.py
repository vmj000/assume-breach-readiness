"""Load scanner credentials and scope from an env-style file or the environment.

Secrets are held in memory only and never written to output.
"""
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

DEFAULT_CREDENTIALS = os.path.expanduser("~/.config/assume-breach-readiness/credentials.env")


class ConfigError(Exception):
    pass


@dataclass
class Config:
    client_id: str
    client_secret: str = field(repr=False)
    project_ids: List[str]
    org_id: Optional[str] = None
    base_url: str = "https://cloud.mongodb.com"

    @property
    def scope(self) -> str:
        return "project" if self.project_ids else "org"


def _parse_env_file(path: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    with open(path) as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):]
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _warn_if_permissive(path: str) -> Optional[str]:
    mode = os.stat(path).st_mode & 0o077
    if mode:
        return f"{path} is readable by group/others; run: chmod 600 {path}"
    return None


def load_config(path: Optional[str] = None, project_ids: Optional[List[str]] = None) -> Config:
    """Environment variables take precedence over the file."""
    path = path or os.environ.get("ABR_CREDENTIALS", DEFAULT_CREDENTIALS)
    values: Dict[str, str] = {}
    if os.path.exists(path):
        warning = _warn_if_permissive(path)
        if warning:
            import sys
            print(f"warning: {warning}", file=sys.stderr)
        values.update(_parse_env_file(path))
    for key in ("ATLAS_CLIENT_ID", "ATLAS_CLIENT_SECRET", "ATLAS_PROJECT_ID", "ATLAS_ORG_ID", "ATLAS_BASE_URL"):
        if os.environ.get(key):
            values[key] = os.environ[key]

    missing = [k for k in ("ATLAS_CLIENT_ID", "ATLAS_CLIENT_SECRET") if not values.get(k)]
    if missing:
        raise ConfigError(f"missing {', '.join(missing)} (looked in {path} and the environment)")

    pids = project_ids or [p.strip() for p in values.get("ATLAS_PROJECT_ID", "").split(",") if p.strip()]
    org_id = values.get("ATLAS_ORG_ID") or None
    if not pids and not org_id:
        raise ConfigError("set ATLAS_PROJECT_ID (comma-separated for several) or ATLAS_ORG_ID")

    return Config(
        client_id=values["ATLAS_CLIENT_ID"],
        client_secret=values["ATLAS_CLIENT_SECRET"],
        project_ids=pids,
        org_id=org_id,
        base_url=values.get("ATLAS_BASE_URL", "https://cloud.mongodb.com").rstrip("/"),
    )
