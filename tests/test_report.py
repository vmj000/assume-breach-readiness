import os
import unittest

from abr.checks import run_all
from abr.cli import _sibling
from abr.report.html import render
from abr.scoring import remediation_plan, score

from test_checks import hardened, ok, paged


class OutputPaths(unittest.TestCase):
    def test_sibling_never_overwrites_snapshot(self):
        for p in ("out/snapshot-20261230.json", "examples/demo-snapshot.json", "x/custom.json", "plain.json"):
            for kind, ext in (("findings", ".json"), ("report", ".html")):
                out = _sibling(p, kind, ext)
                self.assertNotEqual(os.path.normpath(out), os.path.normpath(p), (p, kind))
        self.assertEqual(_sibling("out/snapshot-1.json", "findings", ".json"), "out/findings-1.json")
        self.assertEqual(_sibling("x/custom.json", "report", ".html"), "x/custom-report.html")


class Scoring(unittest.TestCase):
    def test_hardened_estate_reaches_level_3(self):
        sc = score(run_all(hardened()))
        self.assertEqual(sc["overall"]["level"], 3)
        self.assertTrue(all(d["level"] == 3 for d in sc["domains"].values()), sc["domains"])

    def test_red_flag_forces_domain_zero_and_caps_overall(self):
        s = hardened()
        s["projects"][0]["resources"]["accessList"] = paged([{"cidrBlock": "0.0.0.0/0"}])
        sc = score(run_all(s))
        self.assertEqual(sc["domains"]["D"]["level"], 0)
        self.assertLessEqual(sc["overall"]["level"], 1)

    def test_unknown_lowers_coverage_not_score(self):
        s = hardened()
        s["projects"][0]["resources"]["auditLog"] = {"status": 401, "error": {"errorCode": "USER_UNAUTHORIZED"}}
        d = score(run_all(s))["domains"]["G"]
        self.assertEqual(d["level"], 3)
        self.assertLess(d["coverage"], 100)

    def test_plan_puts_red_flags_in_30_days(self):
        s = hardened()
        s["projects"][0]["resources"]["auditLog"] = ok({"enabled": False})
        plan = remediation_plan(run_all(s))
        self.assertIn("G1", [i["checkId"] for i in plan["30"]])


class BreakGlass(unittest.TestCase):
    def _b1(self, user):
        s = hardened()
        s["projects"][0]["resources"]["databaseUsers"]["data"]["results"].append(user)
        return [f for f in run_all(s) if f.check_id == "B1"][0]

    def test_short_lived_passwordless_admin_passes(self):
        f = self._b1({"username": "bg", "roles": [{"roleName": "atlasAdmin"}], "x509Type": "MANAGED",
                      "deleteAfterDate": "2027-01-02T00:00:00Z"})
        self.assertEqual(f.status, "PASS")

    def test_password_or_long_lived_admin_fails(self):
        for u in ({"username": "a", "roles": [{"roleName": "atlasAdmin"}],
                   "deleteAfterDate": "2027-01-02T00:00:00Z"},
                  {"username": "b", "roles": [{"roleName": "atlasAdmin"}], "x509Type": "MANAGED",
                   "deleteAfterDate": "2027-06-01T00:00:00Z"}):
            f = self._b1(u)
            self.assertEqual((f.status, f.auto_critical), ("FAIL", True), u["username"])


class Html(unittest.TestCase):
    def test_renders_and_escapes(self):
        s = hardened()
        s["projects"][0]["resources"]["accessList"] = paged([{"cidrBlock": "0.0.0.0/0",
                                                              "comment": "<script>alert(1)</script>"}])
        html = render(run_all(s), s["meta"], org_name="<b>Acme</b>")
        self.assertIn("<!doctype html>", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<b>Acme</b>", html)
        self.assertIn("Red flags", html)


if __name__ == "__main__":
    unittest.main()
