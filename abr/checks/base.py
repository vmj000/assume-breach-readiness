"""Check framework: snapshot accessors, the check registry and the Finding model.

Status semantics
  PASS      control observed and adequate
  FAIL      control missing or weak (carries a severity)
  UNKNOWN   the scanner could not see the resource (role too low, endpoint error)
  MANUAL    not observable through the Admin API; must be confirmed in interview
  N/A       not applicable to this estate
UNKNOWN is never counted as a pass.
"""
import datetime
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional

PASS, FAIL, UNKNOWN, MANUAL, NA = "PASS", "FAIL", "UNKNOWN", "MANUAL", "N/A"
SEVERITIES = ("critical", "high", "medium", "low", "info")

DOMAINS = {
    "A": "Atlas admin access (control plane)",
    "B": "Database access (data plane)",
    "C": "AI and agent access",
    "D": "Network exposure",
    "E": "Encryption",
    "F": "Backup and ransomware resilience",
    "G": "Logging and detection",
    "H": "Guardrails and governance",
}

ROLE_HINT = {401: "not visible with this role", 403: "forbidden for this role", 404: "not found"}


# ---------------------------------------------------------------- snapshot access
class Res:
    """One collected resource: {"status", "data"} or {"status", "error"}."""

    def __init__(self, rec: Optional[Dict[str, Any]]):
        rec = rec or {"status": 0, "error": {"errorCode": "NOT_COLLECTED"}}
        self.status: int = rec.get("status", 0)
        self.data: Any = rec.get("data")
        self.error: Dict[str, Any] = rec.get("error") or {}

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def items(self) -> List[Any]:
        if isinstance(self.data, dict) and "results" in self.data:
            return self.data.get("results") or []
        if isinstance(self.data, list):
            return self.data
        return []

    @property
    def obj(self) -> Dict[str, Any]:
        return self.data if isinstance(self.data, dict) else {}

    def why_unavailable(self) -> str:
        hint = ROLE_HINT.get(self.status, "error")
        code = self.error.get("errorCode") or ""
        return f"HTTP {self.status} {code} ({hint})".replace("  ", " ")


class ClusterCtx:
    def __init__(self, project: "ProjectCtx", summary: Dict[str, Any], resources: Dict[str, Any]):
        self.project = project
        self.summary = summary
        self.name: str = summary.get("name", "?")
        self._resources = resources

    def res(self, key: str) -> Res:
        return Res(self._resources.get(key))

    @property
    def scope(self) -> str:
        return f"{self.project.scope}/cluster:{self.name}"

    @property
    def provider_regions(self) -> List[Dict[str, Any]]:
        specs = self.summary.get("effectiveReplicationSpecs") or self.summary.get("replicationSpecs") or []
        return [rc for spec in specs for rc in spec.get("regionConfigs", [])]

    @property
    def providers(self) -> List[str]:
        out = []
        for rc in self.provider_regions:
            p = rc.get("providerName")
            if p == "TENANT":
                p = rc.get("backingProviderName") or p
            if p and p not in out:
                out.append(p)
        return out

    @property
    def instance_size(self) -> Optional[str]:
        for rc in self.provider_regions:
            spec = rc.get("effectiveElectableSpecs") or rc.get("electableSpecs") or {}
            if spec.get("instanceSize"):
                return spec["instanceSize"]
        return None


class ProjectCtx:
    def __init__(self, snap: Dict[str, Any]):
        self.id: str = snap["id"]
        self._resources = snap["resources"]
        self.name: str = (Res(self._resources.get("project")).obj.get("name")) or self.id
        cl_list = {c.get("name"): c for c in Res(self._resources.get("clusters")).items}
        self.clusters = [ClusterCtx(self, cl_list.get(c["name"], {"name": c["name"]}), c["resources"])
                         for c in snap.get("clusters", [])]

    def res(self, key: str) -> Res:
        return Res(self._resources.get(key))

    @property
    def scope(self) -> str:
        return f"project:{self.name}"


class Context:
    def __init__(self, snapshot: Dict[str, Any]):
        self.snapshot = snapshot
        self.meta = snapshot.get("meta", {})
        org = snapshot.get("org") or {}
        self.org_id = org.get("id")
        self._org = org.get("resources", {})
        self.projects = [ProjectCtx(p) for p in snapshot.get("projects", [])]
        self.now = parse_time(self.meta.get("collectedAt")) or datetime.datetime.now(datetime.timezone.utc)

    def org(self, key: str) -> Res:
        return Res(self._org.get(key))

    @property
    def org_name(self) -> str:
        return self.org("org").obj.get("name") or (self.org_id or "org")

    def days_since(self, ts: Optional[str]) -> Optional[float]:
        t = parse_time(ts)
        return None if t is None else (self.now - t).total_seconds() / 86400


def parse_time(ts: Optional[str]) -> Optional[datetime.datetime]:
    if not ts or not isinstance(ts, str):
        return None
    try:
        t = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)


# ---------------------------------------------------------------- findings
@dataclass
class Result:
    status: str
    scope: str
    summary: str
    evidence: List[str] = field(default_factory=list)
    severity: Optional[str] = None  # override the check default (FAIL only)
    red_flag: Optional[bool] = None  # override the check's auto_critical for this result


@dataclass
class Finding:
    check_id: str
    domain: str
    title: str
    status: str
    severity: Optional[str]
    scope: str
    summary: str
    evidence: List[str]
    why: str
    fix: str
    auto_critical: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CheckSpec:
    id: str
    domain: str
    title: str
    severity: str
    why: str
    fix: str
    auto_critical: bool
    fn: Callable[[Context], Iterable[Result]]


REGISTRY: List[CheckSpec] = []


def check(id: str, domain: str, title: str, severity: str, why: str, fix: str, auto_critical: bool = False):
    """Register a check. `auto_critical` marks red flags that force a domain to level 0."""
    assert domain in DOMAINS and severity in SEVERITIES

    def deco(fn: Callable[[Context], Iterable[Result]]):
        REGISTRY.append(CheckSpec(id, domain, title, severity, why, fix, auto_critical, fn))
        return fn
    return deco


def unknown(scope: str, res: Res, what: str) -> Result:
    return Result(UNKNOWN, scope, f"Could not read {what}: {res.why_unavailable()}")


def cap(items: List[str], n: int = 10) -> List[str]:
    return items[:n] + ([f"... and {len(items) - n} more"] if len(items) > n else [])


def run_all(snapshot: Dict[str, Any]) -> List[Finding]:
    ctx = Context(snapshot)
    findings: List[Finding] = []
    for spec in sorted(REGISTRY, key=lambda s: (s.domain, _id_key(s.id))):
        try:
            results = list(spec.fn(ctx))
        except Exception as exc:  # a broken check must not hide the rest of the report
            results = [Result(UNKNOWN, "scanner", f"check raised {type(exc).__name__}: {exc}")]
        for r in results:
            sev = (r.severity or spec.severity) if r.status == FAIL else None
            findings.append(Finding(spec.id, spec.domain, spec.title, r.status, sev, r.scope, r.summary,
                                    r.evidence, spec.why, spec.fix,
                                    auto_critical=r.status == FAIL and
                                    (spec.auto_critical if r.red_flag is None else r.red_flag)))
    return findings


def _id_key(cid: str):
    return (cid[0], int(cid[1:]) if cid[1:].isdigit() else 0)
