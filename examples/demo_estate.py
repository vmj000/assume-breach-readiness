"""Generate a fictional Atlas snapshot for the sample report.

"Northwind Payments" is made up. IPs come from the RFC 5737 documentation ranges, IDs are placeholders,
and personal data is pre-redacted, so the output is safe to publish. The estate mixes a mostly
hardened production project with a loosely governed AI lab, so the report shows every status.

    python3 examples/demo_estate.py            # writes examples/demo-snapshot.json
"""
import json
import os
import random

NOW = "2026-12-30T00:00:00+00:00"
ORG = "000000000000000000000001"
PROD, LAB = "0000000000000000000000a1", "0000000000000000000000b2"
rng = random.Random(7)


def ok(data):
    return {"status": 200, "version": "2024-08-05", "data": data}


def paged(items):
    return ok({"results": items, "totalCount": len(items)})


def denied():
    return {"status": 401, "version": "2024-08-05",
            "error": {"errorCode": "USER_UNAUTHORIZED", "detail": "Current user is not authorized."}}


def red(i):
    return f"redacted:{i:012x}"


def dbuser(name, roles, auth="password", scopes=None, expires=None, labels=None):
    u = {"username": name, "databaseName": "$external" if auth != "password" else "admin",
         "roles": [{"roleName": r, "databaseName": db} for r, db in roles],
         "awsIAMType": "ROLE" if auth == "aws-iam" else "NONE",
         "x509Type": "MANAGED" if auth == "x509" else "NONE",
         "oidcAuthType": "USER" if auth == "oidc" else "NONE",
         "ldapAuthType": "NONE", "scopes": [{"name": s, "type": "CLUSTER"} for s in (scopes or [])],
         "labels": labels or []}
    if expires:
        u["deleteAfterDate"] = expires
    return u


def cluster(name, provider, region, size, *, cmk=True, backup=True, pit=True, paused=False, tags=True,
            version="8.0", redact=True):
    return {"name": name, "clusterType": "REPLICASET", "backupEnabled": backup, "pitEnabled": pit,
            "paused": paused, "encryptionAtRestProvider": provider if cmk else "NONE",
            "mongoDBMajorVersion": version, "redactClientLogData": redact,
            "tags": [{"key": "environment", "value": name.split("-")[0]}] if tags else [],
            "replicationSpecs": [{"regionConfigs": [{"providerName": provider, "regionName": region,
                                                     "electableSpecs": {"instanceSize": size}}]}],
            "effectiveReplicationSpecs": [{"regionConfigs": [{"providerName": provider, "regionName": region,
                                                              "effectiveElectableSpecs": {"instanceSize": size}}]}]}


def cluster_res(tls="TLS1_2", js=False, copies=None, snap_age_h=4, window=7):
    return {
        "processArgs": ok({"minimumEnabledTlsProtocol": tls, "javascriptEnabled": js}),
        "backupSchedule": ok({"copySettings": copies or [], "restoreWindowDays": window}),
        "snapshots": ok({"totalCount": 42, "latest": [
            {"createdAt": f"2026-12-29T{24 - snap_age_h:02d}:00:00Z" if snap_age_h < 24 else "2026-12-20T10:00:00Z",
             "status": "completed", "snapshotType": "scheduled", "frequencyType": "hourly"}]}),
    }


def alerts(security):
    ops = ["OUTSIDE_METRIC_THRESHOLD", "NO_PRIMARY", "HOST_NOT_ENOUGH_DISK_SPACE", "REPLICATION_OPLOG_WINDOW_RUNNING_OUT",
           "CLUSTER_MONGOS_IS_MISSING", "DISK_AUTO_SCALE_INITIATED"]
    sec = ["JOINED_GROUP", "USER_ROLES_CHANGED_AUDIT", "API_KEY_ACCESS_LIST_ENTRY_ADDED",
           "NETWORK_PERMISSION_ENTRY_ADDED", "MONGODB_USER_ADDED_AUDIT"] if security else ["JOINED_GROUP"]
    return paged([{"eventTypeName": e, "enabled": True} for e in ops + sec])


def sa(name, roles, created, expires, last_used, desc=""):
    return {"name": name, "description": desc, "roles": roles, "clientId": f"mdb_sa_id_{name[:6]}",
            "secrets": [{"createdAt": created, "expiresAt": expires, "lastUsedAt": last_used,
                         "maskedSecretValue": "mdb_sa_sk_****"}]}


prod = {
    "project": ok({"id": PROD, "name": "payments-prod", "orgId": ORG}),
    "settings": ok({"isDataExplorerEnabled": True, "isDataExplorerGenAISampleDocumentPassingEnabled": False}),
    "users": paged([]), "teams": paged([]), "invites": ok([]), "apiKeys": paged([]),
    "serviceAccounts": paged([
        sa("terraform-ci", ["GROUP_OWNER"], "2026-10-01T00:00:00Z", "2026-12-31T00:00:00Z", "2026-12-29T08:00:00Z"),
        sa("fraud-insights-agent", ["GROUP_READ_ONLY"], "2026-11-15T00:00:00Z", "2027-02-13T00:00:00Z",
           "2026-12-29T23:00:00Z", "Read-only MCP server for the fraud analyst copilot"),
    ]),
    "databaseUsers": paged([
        dbuser("arn:aws:iam::000000000000:role/payments-api", [("readWrite", "payments")], "aws-iam",
               ["prod-payments"]),
        dbuser("arn:aws:iam::000000000000:role/ledger-worker", [("readWrite", "ledger")], "aws-iam",
               ["prod-payments"]),
        dbuser("fraud-insights-agent", [("readPayments", "admin")], "oidc", ["prod-payments"]),
        dbuser("reporting-etl", [("readAnyDatabase", "admin")], "password"),
        dbuser("break-glass-dba", [("atlasAdmin", "admin")], "x509", expires="2027-01-02T00:00:00Z"),
    ]),
    "customDBRoles": ok([{"roleName": "readPayments", "actions": [{"action": "FIND"}], "inheritedRoles": []}]),
    "userSecurity": ok({"customerX509": {"cas": "configured"}, "ldap": {"authenticationEnabled": False}}),
    "accessList": paged([{"cidrBlock": "203.0.113.16/28", "comment": "corp egress NAT"},
                         {"cidrBlock": "198.51.100.0/22", "comment": "partner bank SFTP range"},
                         {"ipAddress": "192.0.2.44", "cidrBlock": "192.0.2.44/32", "comment": "",
                          "deleteAfterDate": "2027-01-05T00:00:00Z"}]),
    "privateEndpoint.AWS": ok([{"cloudProvider": "AWS", "regionName": "AP_SOUTHEAST_2", "status": "AVAILABLE",
                                "interfaceEndpoints": ["vpce-0example"]}]),
    "privateEndpoint.AZURE": ok([]), "privateEndpoint.GCP": ok([]),
    "peers.AWS": paged([]), "peers.AZURE": paged([]), "peers.GCP": paged([]),
    "encryptionAtRest": ok({"awsKms": {"enabled": True, "valid": True, "region": "AP_SOUTHEAST_2",
                                       "requirePrivateNetworking": True},
                            "azureKeyVault": {"enabled": False}, "googleCloudKms": {"enabled": False}}),
    "backupCompliancePolicy": ok({"projectId": PROD, "state": "ACTIVE", "deletable": False,
                                  "copyProtectionEnabled": False, "pitEnabled": True,
                                  "encryptionAtRestEnabled": True, "restoreWindowDays": 7,
                                  "scheduledPolicyItems": [{"frequencyType": "hourly"}, {"frequencyType": "daily"}],
                                  "authorizedEmail": red(1), "updatedUser": red(1)}),
    "auditLog": ok({"enabled": True, "configurationType": "FILTER_BUILDER", "auditAuthorizationSuccess": False}),
    "pushBasedLogExport": ok({"state": "ACTIVE", "bucketName": "northwind-atlas-logs"}),
    "alertConfigs": alerts(security=True),
    "integrations": paged([{"type": "PAGER_DUTY"}, {"type": "DATADOG"}]),
    "maintenanceWindow": ok({"dayOfWeek": 1, "hourOfDay": 3}),
    "clusters": paged([cluster("prod-payments", "AWS", "AP_SOUTHEAST_2", "M50"),
                       cluster("prod-ledger", "AWS", "AP_SOUTHEAST_2", "M30", redact=False)]),
}
prod_clusters = [
    {"name": "prod-payments", "resources": cluster_res(copies=[{"cloudProvider": "AWS", "regionName": "AP_SOUTHEAST_4"}])},
    {"name": "prod-ledger", "resources": cluster_res(js=True)},
]

lab = {
    "project": ok({"id": LAB, "name": "ai-lab", "orgId": ORG}),
    "settings": ok({"isDataExplorerEnabled": True, "isDataExplorerGenAISampleDocumentPassingEnabled": True}),
    "users": paged([]), "teams": paged([]),
    "invites": ok([{"username": red(9), "createdAt": "2026-10-02T00:00:00Z"},
                   {"username": red(10), "createdAt": "2026-11-20T00:00:00Z"}]),
    "apiKeys": paged([{"publicKey": "abcdwxyz", "desc": "hackathon key", "roles": [{"roleName": "GROUP_OWNER"}]}]),
    "serviceAccounts": paged([
        sa("support-copilot-mcp", ["GROUP_OWNER"], "2025-06-01T00:00:00Z", "2027-06-01T00:00:00Z",
           "2026-12-28T00:00:00Z", "MCP server for the support assistant"),
        sa("notebook-runner", ["GROUP_DATA_ACCESS_READ_WRITE"], "2026-03-01T00:00:00Z", "2026-12-31T00:00:00Z", None),
    ]),
    "databaseUsers": paged([
        dbuser("support-copilot-agent", [("atlasAdmin", "admin")], "password"),
        dbuser("rag-ingest-bot", [("readWriteAnyDatabase", "admin")], "password"),
        dbuser("data-scientist-shared", [("readWrite", "customers"), ("dbOwner", "features")], "password"),
        dbuser("embeddings-svc", [("readWrite", "vectors")], "oidc", ["lab-vectors"]),
    ]),
    "customDBRoles": ok([]),
    "userSecurity": ok({"customerX509": {}, "ldap": {"authenticationEnabled": False}}),
    "accessList": paged([{"cidrBlock": "0.0.0.0/0", "comment": "temporary for demo"},
                         {"cidrBlock": "198.51.0.0/16", "comment": "cloud notebook range"}]
                        + [{"ipAddress": f"192.0.2.{i}", "cidrBlock": f"192.0.2.{i}/32",
                            "comment": "" if i % 3 else f"home {i}"} for i in range(10, 70)]),
    "privateEndpoint.AWS": ok([]), "privateEndpoint.AZURE": ok([]), "privateEndpoint.GCP": ok([]),
    "peers.AWS": paged([]), "peers.AZURE": paged([]), "peers.GCP": paged([]),
    "encryptionAtRest": ok({"awsKms": {"enabled": False}, "azureKeyVault": {"enabled": False},
                            "googleCloudKms": {"enabled": False}}),
    "backupCompliancePolicy": {"status": 404, "version": "2024-08-05",
                               "error": {"errorCode": "BACKUP_COMPLIANCE_POLICY_NOT_FOUND"}},
    "auditLog": ok({"enabled": False}),
    "pushBasedLogExport": ok({"state": "UNCONFIGURED"}),
    "alertConfigs": alerts(security=False),
    "integrations": paged([]),
    "maintenanceWindow": ok({"startASAP": False}),
    "clusters": paged([cluster("lab-vectors", "AWS", "AP_SOUTHEAST_2", "M10", cmk=False, pit=False, tags=False,
                               redact=False),
                       cluster("lab-legacy", "AWS", "AP_SOUTHEAST_2", "M10", cmk=False, backup=False, pit=False,
                               version="6.0", tags=False, redact=False)]),
}
lab_clusters = [
    {"name": "lab-vectors", "resources": cluster_res(js=True, snap_age_h=30)},
    {"name": "lab-legacy", "resources": cluster_res(tls="TLS1_1", js=True)},
]


def org_users():
    users = []
    for i in range(48):
        days = rng.choice([1, 3, 8, 15, 30, 45, 60, 120, 200, 400]) if i % 6 else None
        last = None if days is None else f"2026-{12 if days < 29 else 11 if days < 59 else 9:02d}-" \
                                         f"{max(1, 29 - days % 28):02d}T00:00:00Z"
        if days and days > 300:
            last = "2025-11-01T00:00:00Z"
        roles = [{"orgId": ORG, "roleName": "ORG_OWNER" if i < 6 else "ORG_MEMBER"}]
        users.append({"id": f"u{i:03d}", "username": red(100 + i), "emailAddress": red(100 + i),
                      "firstName": red(200 + i), "lastName": red(300 + i), "lastAuth": last, "roles": roles})
    return users


def org_keys():
    keys = []
    for i in range(28):
        role = "ORG_OWNER" if i < 3 else rng.choice(["ORG_MEMBER", "ORG_READ_ONLY", "GROUP_OWNER"])
        keys.append({"publicKey": f"key{i:05d}", "desc": rng.choice(["ci pipeline", "monitoring export",
                                                                       "old migration", "team script", ""]),
                     "roles": [{"orgId": ORG, "roleName": role}]})
    return keys


snapshot = {
    "meta": {"tool": "assume-breach-readiness", "toolVersion": "0.1.0", "collectedAt": NOW, "scope": "project",
             "piiRedacted": True, "requestCount": 0, "durationSeconds": 0,
             "coverage": {"readable": 0, "denied": ["org.federationSettings (USER_UNAUTHORIZED)",
                                                    "org.serviceAccounts (USER_UNAUTHORIZED)"], "otherErrors": []},
             "sampleNote": "<strong>Sample report.</strong> Northwind Payments is a fictional company. This page "
                           "was generated by the real scanner from a synthetic snapshot "
                           "(<code>examples/demo_estate.py</code>); no real Atlas organization is described."},
    "org": {"id": ORG, "resources": {
        "org": ok({"id": ORG, "name": "Northwind Payments"}),
        "settings": ok({"multiFactorAuthRequired": True, "apiAccessListRequired": False,
                        "securityContact": red(999), "genAIFeaturesEnabled": True, "restrictEmployeeAccess": False}),
        "users": paged(org_users()),
        "teams": paged([]),
        "invites": denied(),
        "apiKeys": paged(org_keys()),
        "serviceAccounts": denied(),
        "resourcePolicies": ok([]),
        "federationSettings": denied(),
    }},
    "projects": [{"id": PROD, "resources": prod, "clusters": prod_clusters},
                 {"id": LAB, "resources": lab, "clusters": lab_clusters}],
}

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo-snapshot.json")
    with open(out, "w") as fh:
        json.dump(snapshot, fh, indent=2, sort_keys=True)
    print(f"wrote {out}")
