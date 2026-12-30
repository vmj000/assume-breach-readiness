"""Domain F: backup and ransomware resilience."""
from .base import FAIL, MANUAL, NA, PASS, Result, check, unknown

MAX_SNAPSHOT_AGE_HOURS = 26


def _policy(p):
    res = p.res("backupCompliancePolicy")
    active = res.ok and bool(res.obj) and res.obj.get("state") in ("ACTIVE", None) and bool(res.obj.get("projectId"))
    return res, active


@check("F1", "F", "Backup Compliance Policy prevents backup deletion", "critical",
       why="Ransomware crews delete backups before encrypting or exfiltrating data. A Backup Compliance Policy "
           "stops anyone, including a hijacked Organization Owner, from deleting snapshots or lowering retention.",
       fix="Project > Backup > Backup Compliance Policy: enable it with deletion protection and point-in-time "
           "restore. Note that it can only be turned off through MongoDB Support, which is the point.",
       auto_critical=True)
def compliance_policy(ctx):
    for p in ctx.projects:
        res, active = _policy(p)
        if not res.ok:
            if res.status == 404:
                yield Result(FAIL, p.scope, "No Backup Compliance Policy is configured.")
            else:
                yield unknown(p.scope, res, "Backup Compliance Policy")
            continue
        if not active:
            yield Result(FAIL, p.scope, "No active Backup Compliance Policy.")
            continue
        o = res.obj
        gaps = []
        if o.get("deletable"):
            gaps.append("snapshots remain deletable (deletable=true)")
        if not o.get("copyProtectionEnabled"):
            gaps.append("copy protection is off, so cross-region copies can be removed")
        if not o.get("pitEnabled"):
            gaps.append("point-in-time restore is not required")
        if not o.get("encryptionAtRestEnabled"):
            gaps.append("encryption at rest is not required")
        ev = [f"restore window {o.get('restoreWindowDays')} day(s); "
              f"{len(o.get('scheduledPolicyItems') or [])} scheduled policy item(s)"]
        if gaps:
            yield Result(FAIL, p.scope, "Backup Compliance Policy is active but weakened: " + "; ".join(gaps) + ".",
                         ev, severity="high" if o.get("deletable") else "medium",
                         red_flag=bool(o.get("deletable")))
        else:
            yield Result(PASS, p.scope, "Backup Compliance Policy is active with deletion and copy protection.", ev)


@check("F2", "F", "Cloud backup enabled on every cluster", "critical",
       why="Without backups, any destructive action (ransomware, a rogue agent, an operator error) is permanent.",
       fix="Enable Cloud Backup on every cluster that holds data you cannot recreate.",
       auto_critical=True)
def backup_enabled(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            if c.summary.get("backupEnabled"):
                yield Result(PASS, c.scope, "Cloud backup is enabled.")
            else:
                yield Result(FAIL, c.scope, "Cloud backup is disabled.")


@check("F3", "F", "Point-in-time restore enabled", "medium",
       why="Point-in-time restore lets you roll back to the minute before an attack instead of losing everything "
           "since the last snapshot.",
       fix="Enable Continuous Cloud Backup (point-in-time restore) on production clusters.")
def pitr(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            if not c.summary.get("backupEnabled"):
                continue
            if c.summary.get("pitEnabled"):
                win = c.res("backupSchedule").obj.get("restoreWindowDays")
                yield Result(PASS, c.scope, "Point-in-time restore is enabled" +
                             (f" ({win}-day window)." if win else "."))
            else:
                yield Result(FAIL, c.scope, "Point-in-time restore is disabled.")


@check("F4", "F", "Snapshot copies in a second region", "medium",
       why="A regional outage, or an attacker who compromises one region's account, should not take every copy "
           "of your data with it.",
       fix="Backup policy > Copy to other regions: add at least one region (another cloud if your policy requires).")
def copies(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            if not c.summary.get("backupEnabled"):
                continue
            res = c.res("backupSchedule")
            if not res.ok:
                yield unknown(c.scope, res, "backup schedule")
                continue
            copies = res.obj.get("copySettings") or []
            if copies:
                yield Result(PASS, c.scope, f"Snapshots copied to {len(copies)} other region(s).",
                             [f"{x.get('cloudProvider')} {x.get('regionName')}" for x in copies])
            else:
                yield Result(FAIL, c.scope, "Snapshots are kept in the primary region only.")


@check("F5", "F", "Recent successful snapshot", "medium",
       why="A backup schedule is only useful if snapshots are being taken and completed.",
       fix="Investigate failed or delayed snapshots; alert on backup failures.")
def recent_snapshot(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            if not c.summary.get("backupEnabled"):
                continue
            if c.summary.get("paused"):
                yield Result(NA, c.scope, "Cluster is paused; no new snapshots are expected while paused.")
                continue
            res = c.res("snapshots")
            if not res.ok:
                yield unknown(c.scope, res, "snapshots")
                continue
            done = [s for s in res.obj.get("latest", []) if s.get("status") == "completed"]
            ages = [a for a in (ctx.days_since(s.get("createdAt")) for s in done) if a is not None]
            if not ages:
                yield Result(FAIL, c.scope, "No completed snapshot found.", severity="high")
            elif min(ages) * 24 > MAX_SNAPSHOT_AGE_HOURS:
                yield Result(FAIL, c.scope, f"Latest completed snapshot is {min(ages):.1f} days old.")
            else:
                yield Result(PASS, c.scope, f"Latest completed snapshot is {min(ages) * 24:.0f} hour(s) old; "
                                            f"{res.obj.get('totalCount')} snapshots retained.")


@check("F6", "F", "Restores are tested", "high",
       why="Recovery that has never been rehearsed tends to fail at the worst time, and recovery time drives "
           "the impact of a ransomware event.",
       fix="Restore production to an isolated cluster at least every 6 months; record the measured recovery time "
           "against the business target.")
def restore_tested(ctx):
    yield Result(MANUAL, "org", "Not observable through the Admin API.",
                 ["Ask: when was production last restored from backup, and how long did it take?"])
