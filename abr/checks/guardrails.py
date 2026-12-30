"""Domain H: guardrails and governance."""
from .base import FAIL, PASS, Result, cap, check, unknown

SHARED_TIERS = {"M0", "M2", "M5", "FLEX", "SERVERLESS"}
MIN_SUPPORTED_MAJOR = 7.0


@check("H1", "H", "Organization Resource Policies enforce guardrails", "medium",
       why="Resource Policies stop risky configurations before they exist: no 0.0.0.0/0, approved clouds and "
           "regions only, minimum TLS. AI-driven scanners find misconfigurations in minutes; prevention beats "
           "detection.",
       fix="Define Atlas Resource Policies (for example: forbid wildcard IP access, restrict providers and regions, "
           "require private endpoints).")
def resource_policies(ctx):
    res = ctx.org("resourcePolicies")
    if not res.ok:
        yield unknown("org", res, "resource policies")
        return
    if res.items:
        yield Result(PASS, "org", f"{len(res.items)} resource polic(ies) defined.",
                     cap([x.get("name", "?") for x in res.items]))
    else:
        yield Result(FAIL, "org", "No Resource Policies defined.")


@check("H2", "H", "Dedicated tiers for workloads that need security controls", "medium",
       why="Shared tiers (M0, Flex) do not support auditing, customer-managed keys, private endpoints or "
           "network peering.",
       fix="Run production and sensitive data on dedicated clusters (M10 or larger).")
def dedicated_tiers(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            size = (c.instance_size or "").upper()
            if not size:
                continue
            if size in SHARED_TIERS:
                yield Result(FAIL, c.scope, f"Cluster runs on shared tier {size}.")
            else:
                yield Result(PASS, c.scope, f"Dedicated tier {size}.")


@check("H3", "H", "Supported MongoDB version", "medium",
       why="Older major versions stop receiving security fixes; attackers automate exploitation of published "
           "vulnerabilities quickly.",
       fix=f"Upgrade clusters to MongoDB {MIN_SUPPORTED_MAJOR:.1f} or later, and keep auto-upgrade of minor versions on.")
def versions(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            v = c.summary.get("mongoDBMajorVersion")
            try:
                major = float(v)
            except (TypeError, ValueError):
                continue
            if major >= MIN_SUPPORTED_MAJOR:
                yield Result(PASS, c.scope, f"MongoDB {v}.")
            else:
                yield Result(FAIL, c.scope, f"MongoDB {v} is below {MIN_SUPPORTED_MAJOR:.1f}.")


@check("H4", "H", "Clusters labelled with environment and data classification", "low",
       why="Without tags it is impossible to apply stricter policies to production or regulated data "
           "consistently, or to see which clusters a finding affects most.",
       fix="Add tags such as environment=prod and data-class=pii to every cluster, ideally from Terraform.")
def labels(ctx):
    for p in ctx.projects:
        unlabelled = [c.name for c in p.clusters if not (c.summary.get("tags") or c.summary.get("labels"))]
        if not p.clusters:
            continue
        if unlabelled:
            yield Result(FAIL, p.scope, f"{len(unlabelled)} of {len(p.clusters)} cluster(s) have no tags.",
                         cap(unlabelled))
        else:
            yield Result(PASS, p.scope, "All clusters are tagged.")
