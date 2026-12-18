import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import websaldiri as w  # noqa: E402

S = Path(__file__).resolve().parent.parent / "samples" / "access.log"


class Tests(unittest.TestCase):
    def setUp(self):
        with S.open(encoding="utf-8") as fh:
            self.reqs = w.parse(fh)
        self.alerts = w.analyze(self.reqs)

    def kinds(self, ip):
        return {a["tur"] for a in self.alerts if a["ip"] == ip}

    def test_parse_skips_garbage(self):
        self.assertEqual(len(self.reqs), 2 + 4 + 3 + 12 + 18 + 1)

    def test_injection_detected_through_url_encoding(self):
        self.assertEqual(self.kinds("203.0.113.9"), {"sqli", "xss", "traversal"})

    def test_sensitive_and_tool(self):
        self.assertEqual(self.kinds("198.51.100.4"), {"hassas-dosya", "saldiri-araci"})

    def test_bruteforce_and_scan(self):
        self.assertIn("kaba-kuvvet", self.kinds("198.51.100.77"))
        self.assertIn("yol-tarama", self.kinds("198.51.100.88"))

    def test_log4shell(self):
        self.assertIn("log4shell", self.kinds("203.0.113.50"))

    def test_clean_visitor_not_flagged(self):
        self.assertEqual(self.kinds("192.0.2.10"), set())

    def test_success_flag(self):
        sqli_ok = [a for a in self.alerts if a["tur"] == "sqli" and a["kod"] == "200"]
        self.assertTrue(sqli_ok and all(a["basarili"] for a in sqli_ok))

    def test_double_encoding(self):
        r = [{"ip": "1.1.1.1", "method": "GET", "path": "/f?x=%252e%252e%252fetc/passwd", "code": "200", "ua": "x"}]
        self.assertTrue(any(a["tur"] == "traversal" for a in w.analyze(r)))

    def test_benign_requests_not_flagged(self):
        benign = ["/search?q=please+select+an+item+from+the+list", "/blog/how-to-use-union-select-tutorial",
                  "/search?q=O%27Reilly+books", "/product?id=12&name=a--b", "/api/items?sort=name--desc",
                  "/article/ls-and-cat-commands", "/news?title=cats+%26+dogs", "/files/report--final.pdf"]
        for path in benign:
            r = [{"ip": "192.0.2.1", "method": "GET", "path": path, "code": "200", "ua": "Mozilla/5.0"}]
            self.assertEqual(w.analyze(r), [], path)

    def test_real_sqli_variants_still_flagged(self):
        evil = ["/i?id=1+union+select+null,null--", "/i?id=1%20UNION%20ALL%20SELECT%20password%20FROM%20users",
                "/i?q=x'+or+'1'='1", "/i?id=1;select+*+from+users", "/i?id=1+select/**/pass/**/from/**/users",
                "/i?id=1+and+sleep(5)", "/i?x=information_schema.tables"]
        for path in evil:
            r = [{"ip": "203.0.113.1", "method": "GET", "path": path, "code": "200", "ua": "x"}]
            self.assertTrue(any(a["tur"] == "sqli" for a in w.analyze(r)), path)

    def test_cli(self):
        self.assertEqual(w.main([str(S)]), 1)
        self.assertEqual(w.main([str(S.parent / "yok")]), 2)


if __name__ == "__main__":
    unittest.main()
