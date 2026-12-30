"""Collect an Atlas configuration snapshot (configuration only, never customer data).

Every resource is stored as {"status", "version", "data"} or {"status", "version", "error"},
so later checks can tell "not configured" apart from "not visible with this role".
"""
import datetime
import hashlib
import re
import secrets
from typing import Any, Callable, Dict, List, Optional, Tuple

from .client import AtlasClient, Response

TOOL_VERSION = "0.1.0"

# (key, path template, paged)
ORG_RESOURCES: List[Tuple[str, str, bool]] = [
    ("org", "/orgs/{org}", False),
    ("settings", "/orgs/{org}/settings", False),
    ("users", "/orgs/{org}/users", True),
    ("teams", "/orgs/{org}/teams", True),
    ("invites", "/orgs/{org}/invites", False),
    ("apiKeys", "/orgs/{org}/apiKeys", True),
    ("serviceAccounts", "/orgs/{org}/serviceAccounts", True),
    ("resourcePolicies", "/orgs/{org}/resourcePolicies", False),
    ("federationSettings", "/orgs/{org}/federationSettings", False),
]

PROJECT_RESOURCES: List[Tuple[str, str, bool]] = [
    ("project", "/groups/{pid}", False),
    ("settings", "/groups/{pid}/settings", False),
    ("users", "/groups/{pid}/users", True),
    ("teams", "/groups/{pid}/teams", True),
    ("invites", "/groups/{pid}/invites", False),
    ("apiKeys", "/groups/{pid}/apiKeys", True),
    ("serviceAccounts", "/groups/{pid}/serviceAccounts", True),
    ("databaseUsers", "/groups/{pid}/databaseUsers", True),
    ("customDBRoles", "/groups/{pid}/customDBRoles/roles", False),
    ("userSecurity", "/groups/{pid}/userSecurity", False),
    ("accessList", "/groups/{pid}/accessList", True),
    ("privateEndpoint.AWS", "/groups/{pid}/privateEndpoint/AWS/endpointService", False),
    ("privateEndpoint.AZURE", "/groups/{pid}/privateEndpoint/AZURE/endpointService", False),
    ("privateEndpoint.GCP", "/groups/{pid}/privateEndpoint/GCP/endpointService", False),
    ("peers.AWS", "/groups/{pid}/peers?providerName=AWS", True),
    ("peers.AZURE", "/groups/{pid}/peers?providerName=AZURE", True),
    ("peers.GCP", "/groups/{pid}/peers?providerName=GCP", True),
    ("encryptionAtRest", "/groups/{pid}/encryptionAtRest", False),
    ("backupCompliancePolicy", "/groups/{pid}/backupCompliancePolicy", False),
    ("auditLog", "/groups/{pid}/auditLog", False),
    ("pushBasedLogExport", "/groups/{pid}/pushBasedLogExport", False),
    ("alertConfigs", "/groups/{pid}/alertConfigs", True),
    ("integrations", "/groups/{pid}/integrations", True),
    ("maintenanceWindow", "/groups/{pid}/maintenanceWindow", False),
    ("clusters", "/groups/{pid}/clusters", True),
]

CLUSTER_RESOURCES: List[Tuple[str, str, bool]] = [
    ("processArgs", "/groups/{pid}/clusters/{cluster}/processArgs", False),
    ("backupSchedule", "/groups/{pid}/clusters/{cluster}/backup/schedule", False),
]

# Fields holding personal data; values are replaced with a stable per-snapshot hash.
PII_KEYS = {
    "emailaddress", "username", "firstname", "lastname", "mobilenumber", "country",
    "authorizedemail", "authorizeduserfirstname", "authorizeduserlastname",
    "securitycontact", "inviterusername", "email",
}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Keys where "username" is a database principal, which the checks need verbatim.
KEEP_USERNAME_IN = {"databaseUsers"}


def _record(resp: Response) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"status": resp.status, "version": resp.version}
    if resp.ok:
        rec["data"] = resp.body
    else:
        body = resp.body if isinstance(resp.body, dict) else {}
        rec["error"] = {"errorCode": body.get("errorCode") or body.get("error"),
                        "detail": body.get("detail") or body.get("reason")}
    return rec


class Redactor:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._salt = secrets.token_hex(16)

    def token(self, value: str) -> str:
        digest = hashlib.sha256((self._salt + value.lower()).encode()).hexdigest()[:12]
        return f"redacted:{digest}"

    def apply(self, obj: Any, keep_username: bool = False) -> Any:
        if not self.enabled:
            return obj
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                lk = k.lower()
                if isinstance(v, str) and v and lk in PII_KEYS and not (keep_username and lk == "username"):
                    out[k] = self.token(v)
                else:
                    out[k] = self.apply(v, keep_username)
            return out
        if isinstance(obj, list):
            return [self.apply(i, keep_username) for i in obj]
        if isinstance(obj, str) and EMAIL_RE.search(obj):
            # catch-all: any email-shaped value in any field (e.g. updatedUser, OIDC db usernames)
            return EMAIL_RE.sub(lambda m: self.token(m.group(0)), obj)
        return obj


def _fetch(client: AtlasClient, path: str, paged: bool) -> Dict[str, Any]:
    resp = client.get_all(path) if paged else client.get(path)
    return _record(resp)


def collect(client: AtlasClient, project_ids: List[str], org_id: Optional[str] = None,
            redact: bool = True, progress: Callable[[str], None] = lambda _m: None) -> Dict[str, Any]:
    redactor = Redactor(redact)
    started = datetime.datetime.now(datetime.timezone.utc)
    snapshot: Dict[str, Any] = {
        "meta": {
            "tool": "assume-breach-readiness",
            "toolVersion": TOOL_VERSION,
            "collectedAt": started.isoformat(),
            "scope": "project" if project_ids else "org",
            "piiRedacted": redact,
        },
        "org": None,
        "projects": [],
    }

    projects: List[Dict[str, Any]] = []
    for pid in project_ids:
        progress(f"project {pid}")
        resources: Dict[str, Any] = {}
        for key, tmpl, paged in PROJECT_RESOURCES:
            rec = _fetch(client, tmpl.format(pid=pid), paged)
            resources[key] = redactor.apply(rec, keep_username=key in KEEP_USERNAME_IN)
        org_id = org_id or (resources["project"].get("data") or {}).get("orgId")

        clusters = []
        cluster_list = (resources["clusters"].get("data") or {}).get("results") or []
        for cl in cluster_list:
            name = cl.get("name")
            progress(f"  cluster {name}")
            cres = {key: _fetch(client, tmpl.format(pid=pid, cluster=name), paged)
                    for key, tmpl, paged in CLUSTER_RESOURCES}
            snap = client.get(f"/groups/{pid}/clusters/{name}/backup/snapshots", params={"itemsPerPage": 5})
            rec = _record(snap)
            if snap.ok and isinstance(snap.body, dict):
                # keep only counts and recency, not full snapshot metadata
                results = snap.body.get("results") or []
                rec["data"] = {"totalCount": snap.body.get("totalCount"),
                               "latest": [{k: s.get(k) for k in ("createdAt", "expiresAt", "status",
                                                                 "snapshotType", "frequencyType")}
                                          for s in results]}
            cres["snapshots"] = rec
            clusters.append({"name": name, "resources": redactor.apply(cres)})
        projects.append({"id": pid, "resources": resources, "clusters": clusters})

    snapshot["projects"] = projects

    if org_id:
        progress(f"org {org_id}")
        org_res = {key: redactor.apply(_fetch(client, tmpl.format(org=org_id), paged))
                   for key, tmpl, paged in ORG_RESOURCES}
        snapshot["org"] = {"id": org_id, "resources": org_res}

    snapshot["meta"]["requestCount"] = client.request_count
    snapshot["meta"]["durationSeconds"] = round(
        (datetime.datetime.now(datetime.timezone.utc) - started).total_seconds(), 1)
    snapshot["meta"]["coverage"] = coverage_summary(snapshot)
    return snapshot


def coverage_summary(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Which resources were readable, and which were denied or missing."""
    readable, denied, other = [], [], []

    def visit(prefix: str, resources: Dict[str, Any]) -> None:
        for key, rec in resources.items():
            label = f"{prefix}{key}"
            st = rec.get("status", 0)
            if 200 <= st < 300:
                readable.append(label)
            elif st in (401, 403):
                denied.append(f"{label} ({rec.get('error', {}).get('errorCode')})")
            else:
                other.append(f"{label} (HTTP {st} {rec.get('error', {}).get('errorCode') or ''})".rstrip())

    if snapshot.get("org"):
        visit("org.", snapshot["org"]["resources"])
    for p in snapshot["projects"]:
        visit(f"project[{p['id']}].", p["resources"])
        for c in p["clusters"]:
            visit(f"project[{p['id']}].cluster[{c['name']}].", c["resources"])
    return {"readable": len(readable), "denied": denied, "otherErrors": other}
