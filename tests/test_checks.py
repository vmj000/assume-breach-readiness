import copy
import unittest

from abr.checks import REGISTRY, run_all


def ok(data):
    return {"status": 200, "data": data}


def paged(items):
    return ok({"results": items, "totalCount": len(items)})


DENIED = {"status": 401, "error": {"errorCode": "USER_UNAUTHORIZED"}}
NOW = "2026-12-30T00:00:00+00:00"


def cluster(name, **kw):
    base = {"name": name, "backupEnabled": True, "pitEnabled": True, "paused": False,
            "encryptionAtRestProvider": "AWS", "mongoDBMajorVersion": "8.0", "redactClientLogData": True,
            "tags": [{"key": "env", "value": "prod"}],
            "replicationSpecs": [{"regionConfigs": [{"providerName": "AWS", "regionName": "AP_SOUTHEAST_2",
                                                     "electableSpecs": {"instanceSize": "M30"}}]}]}
    base.update(kw)
    return base


def hardened():
    users = [{"username": "orders-svc", "roles": [{"roleName": "readWrite", "databaseName": "orders"}],
              "awsIAMType": "ROLE", "x509Type": "NONE", "oidcAuthType": "NONE", "ldapAuthType": "NONE",
              "scopes": [{"name": "prod", "type": "CLUSTER"}]},
             {"username": "support-agent", "roles": [{"roleName": "read", "databaseName": "orders"}],
              "awsIAMType": "NONE", "x509Type": "NONE", "oidcAuthType": "USER", "ldapAuthType": "NONE",
              "scopes": [{"name": "prod", "type": "CLUSTER"}]}]
    project = {
        "project": ok({"id": "p1", "name": "Prod", "orgId": "o1"}),
        "settings": ok({"isDataExplorerGenAISampleDocumentPassingEnabled": False}),
        "invites": ok([]),
        "serviceAccounts": paged([{"name": "ci-deployer", "roles": ["GROUP_CLUSTER_MANAGER"],
                                   "secrets": [{"createdAt": "2026-12-01T00:00:00Z", "expiresAt": "2027-02-01T00:00:00Z",
                                                "lastUsedAt": "2026-12-29T00:00:00Z"}]}]),
        "databaseUsers": paged(users),
        "customDBRoles": ok([{"roleName": "ordersReader"}]),
        "accessList": paged([{"cidrBlock": "203.0.113.10/32", "comment": "office egress"}]),
        "privateEndpoint.AWS": ok([{"status": "AVAILABLE", "regionName": "AP_SOUTHEAST_2",
                                    "interfaceEndpoints": ["vpce-1"]}]),
        "peers.AWS": paged([]),
        "encryptionAtRest": ok({"awsKms": {"enabled": True, "valid": True}}),
        "backupCompliancePolicy": ok({"projectId": "p1", "state": "ACTIVE", "deletable": False,
                                      "copyProtectionEnabled": True, "pitEnabled": True,
                                      "encryptionAtRestEnabled": True, "restoreWindowDays": 7}),
        "auditLog": ok({"enabled": True, "configurationType": "FILTER_BUILDER"}),
        "pushBasedLogExport": ok({"state": "ACTIVE", "bucketName": "logs"}),
        "alertConfigs": paged([{"eventTypeName": e, "enabled": True} for e in
                               ("JOINED_GROUP", "USER_ROLES_CHANGED_AUDIT", "API_KEY_ACCESS_LIST_ENTRY_ADDED")]),
        "integrations": paged([{"type": "PAGER_DUTY"}]),
        "clusters": paged([cluster("prod")]),
    }
    cres = {"processArgs": ok({"minimumEnabledTlsProtocol": "TLS1_2", "javascriptEnabled": False}),
            "backupSchedule": ok({"copySettings": [{"cloudProvider": "AWS", "regionName": "AP_SOUTHEAST_4"}],
                                  "restoreWindowDays": 7}),
            "snapshots": ok({"totalCount": 20, "latest": [{"createdAt": "2026-12-29T20:00:00Z",
                                                           "status": "completed"}]})}
    org = {"org": ok({"id": "o1", "name": "Acme"}),
           "settings": ok({"multiFactorAuthRequired": True, "apiAccessListRequired": True,
                           "securityContact": "sec@acme.test", "genAIFeaturesEnabled": False}),
           "users": paged([{"username": "a", "lastAuth": "2026-12-20T00:00:00Z",
                            "roles": [{"roleName": "ORG_OWNER"}]}]),
           "apiKeys": paged([]),
           "resourcePolicies": ok([{"name": "no-wildcard-ip"}]),
           "federationSettings": ok({"id": "fed1"})}
    return {"meta": {"collectedAt": NOW},
            "org": {"id": "o1", "resources": org},
            "projects": [{"id": "p1", "resources": project, "clusters": [{"name": "prod", "resources": cres}]}]}


def statuses(findings, cid):
    return {f.status for f in findings if f.check_id == cid}


class HardenedEstate(unittest.TestCase):
    def test_no_failures_or_unknowns(self):
        findings = run_all(hardened())
        bad = [(f.check_id, f.status, f.summary) for f in findings if f.status in ("FAIL", "UNKNOWN")]
        self.assertEqual(bad, [])

    def test_every_check_emits_a_result(self):
        ids = {f.check_id for f in run_all(hardened())}
        self.assertEqual(ids, {s.id for s in REGISTRY})


class ExposedEstate(unittest.TestCase):
    def setUp(self):
        s = hardened()
        p = s["projects"][0]["resources"]
        p["accessList"] = paged([{"cidrBlock": "0.0.0.0/0"}, {"cidrBlock": "10.0.0.0/8", "comment": "corp"}])
        p["databaseUsers"] = paged([
            {"username": "app", "roles": [{"roleName": "atlasAdmin"}], "awsIAMType": "NONE", "x509Type": "NONE",
             "oidcAuthType": "NONE", "ldapAuthType": "NONE"},
            {"username": "mcp_user", "roles": [{"roleName": "readWriteAnyDatabase"}], "awsIAMType": "NONE",
             "x509Type": "NONE", "oidcAuthType": "NONE", "ldapAuthType": "NONE"}])
        p["auditLog"] = ok({"enabled": False})
        p["backupCompliancePolicy"] = {"status": 404, "error": {"errorCode": "RESOURCE_NOT_FOUND"}}
        p["encryptionAtRest"] = ok({"awsKms": {"enabled": False}})
        s["org"]["resources"]["settings"]["data"]["multiFactorAuthRequired"] = False
        self.findings = run_all(s)

    def test_red_flags_raised(self):
        red = {f.check_id for f in self.findings if f.auto_critical}
        self.assertTrue({"A1", "B1", "C1", "D1", "F1", "G1"} <= red, red)

    def test_specific_failures(self):
        for cid in ("D2", "B2", "B3", "E1"):
            self.assertIn("FAIL", statuses(self.findings, cid), cid)


class Visibility(unittest.TestCase):
    def test_denied_resources_are_unknown_never_pass(self):
        s = hardened()
        for key in ("auditLog", "backupCompliancePolicy", "databaseUsers", "accessList", "encryptionAtRest"):
            s["projects"][0]["resources"][key] = copy.deepcopy(DENIED)
        s["org"]["resources"]["settings"] = copy.deepcopy(DENIED)
        f = run_all(s)
        for cid in ("G1", "F1", "B1", "D1", "E1", "A1"):
            self.assertEqual(statuses(f, cid), {"UNKNOWN"}, cid)

    def test_empty_snapshot_does_not_crash(self):
        findings = run_all({"meta": {}, "org": None, "projects": []})
        self.assertFalse([f for f in findings if f.scope == "scanner"])


class EdgeCases(unittest.TestCase):
    def test_paused_cluster_snapshot_age_not_failed(self):
        s = hardened()
        s["projects"][0]["resources"]["clusters"] = paged([cluster("prod", paused=True)])
        s["projects"][0]["clusters"][0]["resources"]["snapshots"]["data"]["latest"][0]["createdAt"] = \
            "2026-12-01T00:00:00Z"
        self.assertEqual(statuses(run_all(s), "F5"), {"N/A"})

    def test_weakened_compliance_policy_is_not_red_flag_unless_deletable(self):
        s = hardened()
        s["projects"][0]["resources"]["backupCompliancePolicy"]["data"]["copyProtectionEnabled"] = False
        f1 = [f for f in run_all(s) if f.check_id == "F1"][0]
        self.assertEqual((f1.status, f1.auto_critical), ("FAIL", False))
        s["projects"][0]["resources"]["backupCompliancePolicy"]["data"]["deletable"] = True
        f1 = [f for f in run_all(s) if f.check_id == "F1"][0]
        self.assertTrue(f1.auto_critical)

    def test_agent_name_heuristic_avoids_substring_matches(self):
        s = hardened()
        s["projects"][0]["resources"]["databaseUsers"]["data"]["results"] = [
            {"username": "storage_reader", "roles": [{"roleName": "read"}], "oidcAuthType": "USER"},
            {"username": "maintenance", "roles": [{"roleName": "read"}], "oidcAuthType": "USER"}]
        self.assertEqual(statuses(run_all(s), "C1"), {"MANUAL"})


if __name__ == "__main__":
    unittest.main()
