"""Domain E: encryption."""
from .base import FAIL, MANUAL, PASS, Result, check, unknown

TLS_ORDER = {"TLS1_0": 0, "TLS1_1": 1, "TLS1_2": 2, "TLS1_3": 3}


@check("E1", "E", "Customer-managed keys for encryption at rest", "high",
       why="With your own KMS key you hold a kill switch: revoking the key makes the data, and every snapshot, "
           "unreadable to anyone, including an attacker with stolen Atlas credentials.",
       fix="Configure Encryption at Rest using AWS KMS, Azure Key Vault or Google Cloud KMS at project level, "
           "then enable it on each cluster.")
def cmk_project(ctx):
    for p in ctx.projects:
        res = p.res("encryptionAtRest")
        if not res.ok:
            yield unknown(p.scope, res, "encryption-at-rest settings")
            continue
        enabled = [name for name in ("awsKms", "azureKeyVault", "googleCloudKms")
                   if (res.obj.get(name) or {}).get("enabled")]
        invalid = [n for n in enabled if not (res.obj.get(n) or {}).get("valid", True)]
        if not enabled:
            yield Result(FAIL, p.scope, "No customer-managed key provider configured for the project.")
        elif invalid:
            yield Result(FAIL, p.scope, f"Key provider configured but reported invalid: {', '.join(invalid)}.",
                         severity="critical")
        else:
            yield Result(PASS, p.scope, f"Customer-managed keys configured: {', '.join(enabled)}.")


@check("E2", "E", "Every cluster encrypted with the customer-managed key", "high",
       why="Configuring a project key protects nothing until each cluster uses it.",
       fix="Edit each cluster > Additional Settings > Manage your own encryption keys = On.")
def cmk_clusters(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            prov = c.summary.get("encryptionAtRestProvider")
            if prov is None:
                yield Result(MANUAL, c.scope, "Encryption provider not reported for this cluster type.")
            elif prov == "NONE":
                yield Result(FAIL, c.scope, "Cluster uses Atlas-managed keys only (encryptionAtRestProvider=NONE).")
            else:
                yield Result(PASS, c.scope, f"Cluster encrypted with {prov} customer-managed key.")


@check("E3", "E", "TLS 1.2 or higher enforced", "high",
       why="Older TLS versions have known weaknesses that make interception and downgrade attacks possible.",
       fix="Cluster > Additional Settings > Minimum TLS Protocol Version = TLS 1.2 (TLS 1.3 where clients support it).")
def tls(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            res = c.res("processArgs")
            tlsv = res.obj.get("minimumEnabledTlsProtocol") if res.ok else \
                (c.summary.get("advancedConfiguration") or {}).get("minimumEnabledTlsProtocol")
            if not tlsv:
                yield unknown(c.scope, res, "cluster TLS settings")
            elif TLS_ORDER.get(tlsv, 0) >= 2:
                yield Result(PASS, c.scope, f"Minimum TLS version is {tlsv}.")
            else:
                yield Result(FAIL, c.scope, f"Minimum TLS version is {tlsv}.")


@check("E4", "E", "Server-side JavaScript disabled", "medium",
       why="$where, $function and mapReduce run JavaScript inside the database; with injection-prone query "
           "construction (including LLM-generated queries) that becomes code execution against your data.",
       fix="Cluster > Additional Settings > Allow Server-Side JavaScript = Off, unless a workload needs it.")
def server_js(ctx):
    for p in ctx.projects:
        for c in p.clusters:
            res = c.res("processArgs")
            if not res.ok:
                yield unknown(c.scope, res, "cluster process arguments")
            elif res.obj.get("javascriptEnabled") is False:
                yield Result(PASS, c.scope, "Server-side JavaScript is disabled.")
            else:
                yield Result(FAIL, c.scope, "Server-side JavaScript is enabled.")


@check("E5", "E", "Sensitive fields encrypted in use (Queryable Encryption or CSFLE)", "high",
       why="Encryption at rest and in transit does not help once someone is authenticated. Field-level "
           "encryption means a stolen admin login, a compromised agent or a database dump still sees only "
           "ciphertext for the fields that matter.",
       fix="Identify regulated fields (PII, PAN, PHI, secrets) and encrypt them client-side with Queryable "
           "Encryption, with keys in your KMS.")
def in_use_encryption(ctx):
    yield Result(MANUAL, "org", "Configured in application drivers; not visible through the Admin API.",
                 ["Ask: which collections hold regulated fields, and are those fields encrypted client-side?"])
