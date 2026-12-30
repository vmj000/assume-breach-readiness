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


class Typography(unittest.TestCase):
    def _html(self, **kw):
        s = hardened()
        return render(run_all(s), s["meta"], **kw)

    def test_default_is_self_contained(self):
        html = self._html()
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertNotIn("Euclid", html)

    def test_mongodb_brand_stacks_and_fallbacks(self):
        html = self._html(brand="mongodb")
        self.assertIn('"Euclid Circular A","DM Sans"', html)
        self.assertIn('"MongoDB Value Serif","Source Serif 4"', html)
        self.assertIn('"Source Code Pro"', html)
        self.assertNotIn("fonts.googleapis.com", html)        # never fetched over the network
        for fam in ("DM Sans", "Source Serif 4", "Source Code Pro"):
            self.assertIn(f'@font-face{{font-family:"{fam}"', html)
        self.assertIn("data:font/woff2;base64,", html)

    def test_mongodb_colors_only_with_brand_and_status_colors_kept(self):
        plain, branded = self._html(), self._html(brand="mongodb")
        self.assertNotIn("#00684A", plain)
        for token in ("#00684A", "#00ED64", "#023430", "#001E2B", "MongoDB Atlas &middot; Security posture"):
            self.assertIn(token, branded)
        for status in ("--critical:#dc3c3d", "--good:#0aac23", "--warning:#fbb315", "--serious:#f18a59"):
            self.assertIn(status, branded)
        self.assertIn(':root[data-theme="dark"]{color-scheme:dark;--bg:#001E2B', branded)

    def test_font_dir_embeds_recognised_files_only(self):
        import tempfile
        from abr.report.fonts import embed_font_dir
        with tempfile.TemporaryDirectory() as d:
            for name in ("EuclidCircularA-Regular.woff2", "EuclidCircularA-Regular.otf",
                         "EuclidCircularA-SemiBold.woff2", "MongoDBValueSerif-Medium.woff", "Random-Font.woff2"):
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(b"\x00font")
            css, used = embed_font_dir(d)
        self.assertEqual(len(used), 3)                       # woff2 preferred over otf; unknown family skipped
        self.assertIn("font-weight:600", css)
        self.assertIn('font-family:"MongoDB Value Serif";font-weight:500', css)
        self.assertNotIn("Random", css)

    def test_cli_refuses_font_embedding_into_public_sample(self):
        import tempfile
        from abr.cli import main
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            rc = main(["report", "--snapshot", os.path.join(here, "examples", "demo-snapshot.json"),
                       "--html", os.path.join(d, "x.html"), "--font-dir", d])
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(os.path.join(d, "x.html")))


if __name__ == "__main__":
    unittest.main()
