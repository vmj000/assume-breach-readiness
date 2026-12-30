"""Domain G: logging and detection."""
from .base import FAIL, MANUAL, PASS, Result, cap, check, unknown

# Substrings of alert event types that relate to access and security changes. Atlas event-type names
# vary by release, so matching is deliberately broad; the evidence lists what matched.
SECURITY_EVENT_HINTS = ("JOINED_GROUP", "REMOVED_FROM_GROUP", "ROLES_CHANGED", "ACCESS_LIST", "WHITELIST",
                        "NETWORK_PERMISSION", "API_KEY", "MONGODB_USER", "DATABASE_USER", "ENCRYPTION_KEY",
                        "SERVICE_ACCOUNT", "MFA", "AUDIT", "BACKUP_COMPLIANCE", "USER_ADDED", "USER_DELETED")
SIEM_TYPES = {"DATADOG", "SPLUNK", "NEW_RELIC", "PROMETHEUS", "PAGER_DUTY", "OPS_GENIE", "VICTOR_OPS",
              "MICROSOFT_TEAMS", "SLACK", "WEBHOOK"}


@check("G1", "G", "Database auditing enabled", "critical",
       why="Without an audit trail you cannot tell what a compromised identity or agent read, changed or "
           "deleted, or prove to regulators that it did not.",
       fix="Project > Advanced > Database Auditing = On; audit authentication, user and role changes, and DDL "
           "at minimum.",
       auto_critical=True)
def auditing(ctx):
    for p in ctx.projects:
        res = p.res("auditLog")
        if not res.ok:
            yield unknown(p.scope, res, "database auditing settings")
            continue
        if res.obj.get("enabled"):
            ev = [f"configuration type: {res.obj.get('configurationType')}",
                  f"successful authorization events audited: {res.obj.get('auditAuthorizationSuccess')}"]
            yield Result(PASS, p.scope, "Database auditing is enabled.", ev)
        else:
            yield Result(FAIL, p.scope, "Database auditing is disabled.")


@check("G2", "G", "Logs exported to customer storage or SIEM", "medium",
       why="Logs that stay in Atlas are short-lived and outside your detection tooling; AI-paced attacks need "
           "correlation in minutes, not a manual download afterwards.",
       fix="Enable push-based log export to S3 (or a log integration) and ingest database and audit logs into "
           "your SIEM.")
def log_export(ctx):
    for p in ctx.projects:
        res = p.res("pushBasedLogExport")
        if not res.ok:
            yield unknown(p.scope, res, "push-based log export")
            continue
        state = res.obj.get("state")
        if state == "ACTIVE":
            yield Result(PASS, p.scope, f"Push-based log export is active (bucket {res.obj.get('bucketName')}).")
        else:
            yield Result(FAIL, p.scope, f"Push-based log export is not active (state={state}).")


@check("G3", "G", "Security-relevant alerts configured", "high",
       why="Atlas can alert on new users, role changes, access-list changes and API key events; without those "
           "alerts, an attacker's persistence steps go unnoticed.",
       fix="Add alerts for project membership and role changes, database user creation, access-list changes and "
           "API key or service account changes, routed to the security on-call.")
def security_alerts(ctx):
    for p in ctx.projects:
        res = p.res("alertConfigs")
        if not res.ok:
            yield unknown(p.scope, res, "alert configurations")
            continue
        sec = sorted({a.get("eventTypeName") for a in res.items if a.get("enabled") and
                      any(h in (a.get("eventTypeName") or "") for h in SECURITY_EVENT_HINTS)})
        total = len(res.items)
        if len(sec) >= 3:
            yield Result(PASS, p.scope, f"{len(sec)} security-related alert type(s) enabled.", cap(sec))
        else:
            yield Result(FAIL, p.scope, f"Only {len(sec)} of {total} enabled alert configurations relate to "
                                        "access or security changes.", cap(sec) or ["none matched"])


@check("G4", "G", "Alerts routed to an incident tool", "medium",
       why="Email-only alerts are slow to triage; routing to an on-call or SIEM tool makes response faster.",
       fix="Add a third-party integration (PagerDuty, Opsgenie, Datadog, Splunk, Microsoft Teams, Slack or a "
           "webhook) and route security alerts to it.")
def integrations(ctx):
    for p in ctx.projects:
        res = p.res("integrations")
        if not res.ok:
            yield unknown(p.scope, res, "third-party integrations")
            continue
        types = sorted({i.get("type") for i in res.items if i.get("type")})
        if set(types) & SIEM_TYPES:
            yield Result(PASS, p.scope, f"Integrations configured: {', '.join(types)}.")
        else:
            yield Result(FAIL, p.scope, "No third-party alerting or observability integration configured.")


@check("G5", "G", "Client data redacted from database logs", "low",
       why="Unredacted logs can contain document values; log pipelines and AI tools that read logs then become "
           "another copy of sensitive data.",
       fix="Enable Log Redaction (redactClientLogData) on clusters holding regulated data.")
def log_redaction(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            v = c.summary.get("redactClientLogData")
            if v is None:
                continue
            if v:
                yield Result(PASS, c.scope, "Client data is redacted from logs.")
            else:
                yield Result(FAIL, c.scope, "Client data is not redacted from logs.")


@check("G6", "G", "Bulk-read (exfiltration) detection", "high",
       why="AI-assisted exfiltration pulls data fast and in volume; a spike in documents returned or network "
           "out is often the only early signal.",
       fix="Alert on query-targeting and network-out anomalies, and build SIEM rules on audit logs for unusual "
           "read volume per identity.")
def exfil_detection(ctx):
    yield Result(MANUAL, "org", "Requires SIEM-side detection rules; not observable through the Admin API.",
                 ["Ask: would you know within 15 minutes if 10x the normal data volume were read?"])
