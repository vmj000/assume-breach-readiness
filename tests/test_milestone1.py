import json
import os
import stat
import tempfile
import unittest

from abr.client import AtlasClient, AuthError, ReadOnlyViolation
from abr.collect import Redactor, collect
from abr.config import Config, ConfigError, load_config


class FakeAtlas:
    """Fake transport: routes GET paths to canned responses and records every call."""

    def __init__(self, routes=None, token_status=200):
        self.routes = routes or {}
        self.calls = []
        self.token_status = token_status

    def __call__(self, method, url, headers, data):
        self.calls.append((method, url, dict(headers)))
        if url.endswith("/api/oauth/token"):
            if self.token_status != 200:
                return self.token_status, {}, b'{"error":"invalid_client"}'
            return 200, {}, json.dumps({"access_token": "tok-123", "expires_in": 3600}).encode()
        path = url.split("/api/atlas/v2", 1)[1]
        base = path.split("?", 1)[0]
        handler = self.routes.get(base)
        if handler is None:
            return 404, {}, b'{"errorCode":"RESOURCE_NOT_FOUND"}'
        if callable(handler):
            return handler(path, headers)
        status, body = handler
        return status, {}, json.dumps(body).encode()


def cfg(**kw):
    base = dict(client_id="mdb_sa_id_x", client_secret="mdb_sa_sk_SECRET", project_ids=["p1"])
    base.update(kw)
    return Config(**base)


class ClientTests(unittest.TestCase):
    def test_non_get_is_refused_without_network(self):
        fake = FakeAtlas()
        client = AtlasClient(cfg(), transport=fake)
        for method in ("POST", "PATCH", "PUT", "DELETE"):
            with self.assertRaises(ReadOnlyViolation):
                client.request(method, "/groups/p1/accessList")
        self.assertEqual(fake.calls, [])

    def test_only_non_get_on_wire_is_token_exchange(self):
        fake = FakeAtlas({"/groups/p1": (200, {"id": "p1"})})
        AtlasClient(cfg(), transport=fake).get("/groups/p1")
        non_get = [c for c in fake.calls if c[0] != "GET"]
        self.assertEqual(len(non_get), 1)
        self.assertTrue(non_get[0][1].endswith("/api/oauth/token"))

    def test_auth_failure_raises_without_leaking_secret(self):
        client = AtlasClient(cfg(), transport=FakeAtlas(token_status=401))
        with self.assertRaises(AuthError) as ctx:
            client.get("/groups/p1")
        self.assertNotIn("SECRET", str(ctx.exception))
        self.assertNotIn("SECRET", repr(cfg()))

    def test_version_fallback_on_406(self):
        def handler(path, headers):
            if "2024-08-05" in headers["Accept"]:
                return 406, {}, b'{"errorCode":"VERSION_DATE_IN_THE_PAST"}'
            return 200, {}, b'{"ok":true}'
        client = AtlasClient(cfg(), transport=FakeAtlas({"/x": handler}))
        resp = client.get("/x")
        self.assertEqual(resp.status, 200)
        self.assertNotEqual(resp.version, "2024-08-05")

    def test_retry_on_429_then_success(self):
        state = {"n": 0}
        def handler(path, headers):
            state["n"] += 1
            if state["n"] < 3:
                return 429, {"Retry-After": "0"}, b"{}"
            return 200, {}, b'{"ok":true}'
        sleeps = []
        client = AtlasClient(cfg(), transport=FakeAtlas({"/x": handler}), sleep=sleeps.append)
        self.assertEqual(client.get("/x", version="2024-08-05").status, 200)
        self.assertEqual(sleeps, [0.0, 0.0])

    def test_paging_collects_all_pages(self):
        data = [{"i": i} for i in range(5)]
        def handler(path, headers):
            q = dict(p.split("=") for p in path.split("?", 1)[1].split("&"))
            n, size = int(q["pageNum"]), int(q["itemsPerPage"])
            chunk = data[(n - 1) * size: n * size]
            return 200, {}, json.dumps({"results": chunk, "totalCount": len(data)}).encode()
        client = AtlasClient(cfg(), transport=FakeAtlas({"/list": handler}))
        resp = client.get_all("/list", page_size=2)
        self.assertEqual(resp.body["results"], data)
        self.assertEqual(resp.body["totalCount"], 5)


class RedactionTests(unittest.TestCase):
    def test_hashes_pii_consistently(self):
        r = Redactor(True)
        out = r.apply({"users": [{"username": "a@x.com", "firstName": "Ann", "roles": ["X"]},
                                 {"username": "A@x.com"}]})
        u0, u1 = out["users"]
        self.assertTrue(u0["username"].startswith("redacted:"))
        self.assertEqual(u0["username"], u1["username"])  # case-insensitive stable token
        self.assertEqual(u0["roles"], ["X"])

    def test_email_in_any_field_is_hashed(self):
        r = Redactor(True)
        out = r.apply({"updatedUser": "ops@corp.com", "note": "by ops@corp.com", "username": "a@b.io"},
                      keep_username=True)
        self.assertTrue(out["updatedUser"].startswith("redacted:"))
        self.assertNotIn("corp.com", out["note"])
        self.assertTrue(out["username"].startswith("redacted:"))  # email-shaped db user still hashed

    def test_database_usernames_kept(self):
        out = Redactor(True).apply({"username": "orders-agent"}, keep_username=True)
        self.assertEqual(out["username"], "orders-agent")


class CollectTests(unittest.TestCase):
    def routes(self):
        return {
            "/groups/p1": (200, {"id": "p1", "orgId": "o1", "name": "P"}),
            "/groups/p1/databaseUsers": (200, {"results": [{"username": "app", "roles": []}], "totalCount": 1}),
            "/groups/p1/clusters": (200, {"results": [{"name": "c1"}], "totalCount": 1}),
            "/groups/p1/clusters/c1/processArgs": (200, {"minimumEnabledTlsProtocol": "TLS1_2"}),
            "/groups/p1/clusters/c1/backup/snapshots": (200, {"results": [{"createdAt": "t", "id": "s"}],
                                                               "totalCount": 9}),
            "/groups/p1/auditLog": (401, {"errorCode": "USER_UNAUTHORIZED"}),
            "/orgs/o1/users": (200, {"results": [{"username": "ceo@corp.com"}], "totalCount": 1}),
        }

    def test_snapshot_shape_coverage_and_redaction(self):
        client = AtlasClient(cfg(), transport=FakeAtlas(self.routes()))
        snap = collect(client, ["p1"])
        proj = snap["projects"][0]
        self.assertEqual(snap["org"]["id"], "o1")
        self.assertEqual(proj["resources"]["databaseUsers"]["data"]["results"][0]["username"], "app")
        self.assertEqual(proj["resources"]["auditLog"]["status"], 401)
        self.assertIn("auditLog", " ".join(snap["meta"]["coverage"]["denied"]))
        snaps = proj["clusters"][0]["resources"]["snapshots"]["data"]
        self.assertEqual(snaps["totalCount"], 9)
        self.assertNotIn("id", snaps["latest"][0])
        org_user = snap["org"]["resources"]["users"]["data"]["results"][0]["username"]
        self.assertTrue(org_user.startswith("redacted:"))
        self.assertNotIn("tok-123", json.dumps(snap))
        self.assertNotIn("SECRET", json.dumps(snap))


class ConfigTests(unittest.TestCase):
    def test_loads_file_and_requires_scope(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.env")
            with open(path, "w") as fh:
                fh.write("ATLAS_CLIENT_ID=id\nexport ATLAS_CLIENT_SECRET='s'\nATLAS_PROJECT_ID=a, b\n")
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("ATLAS_")}
            try:
                c = load_config(path)
                self.assertEqual(c.project_ids, ["a", "b"])
                self.assertEqual(c.scope, "project")
                with open(path, "w") as fh:
                    fh.write("ATLAS_CLIENT_ID=id\nATLAS_CLIENT_SECRET=s\n")
                with self.assertRaises(ConfigError):
                    load_config(path)
            finally:
                os.environ.update(saved)


if __name__ == "__main__":
    unittest.main()
