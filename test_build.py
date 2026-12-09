import tempfile
import unittest
from pathlib import Path
from build import BLOCK, SUFFIX, parse, format_rules, read_rules


class RuleSemantics(unittest.TestCase):
    def test_scoped_rules_and_urls(self):
        for row in (b"||news.example.com/ad", b"||example.com^$third-party",
                    b"||example.com^$badfilter", b"*keyword*", b"example.com##.ad",
                    b"0.0.0.0", b"<html>"):
            self.assertIsNone(parse(row, SUFFIX))

    def test_blocked_parent_and_exact_host(self):
        rules = {b"host.example.com": BLOCK, b"a.host.example.com": BLOCK,
                 b"ads.example.com": SUFFIX, b"x.ads.example.com": BLOCK}
        self.assertEqual(set(format_rules(rules, set())),
                         {b"0.0.0.0 host.example.com\n", b"0.0.0.0 a.host.example.com\n", b"||ads.example.com^\n"})

    def test_protected_ancestor_does_not_swallow_valid_children(self):
        rules = {b"example.com": SUFFIX, b"ads.example.com": SUFFIX}
        self.assertEqual(list(format_rules(rules, {b"example.com"})), [b"||ads.example.com^\n"])

    def test_scoped_source_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/"source.txt"
            file.write_bytes(b"||a.example.com^\n@@||safe.a.example.com^\n||other.example.com^\n")
            self.assertEqual(read_rules(file, SUFFIX), {b"other.example.com": SUFFIX})

