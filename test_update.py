import hashlib
import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import update


def varint(value):
    result = bytearray()
    while value > 0x7f:
        result.append((value & 0x7f) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def bytes_field(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


def domain_entry(domain_type, value):
    return varint(8) + varint(domain_type) + bytes_field(2, value.encode())


def geosite(entries):
    category = bytes_field(1, b"CATEGORY-ADS-ALL")
    for domain_type, value in entries:
        category += bytes_field(2, domain_entry(domain_type, value))
    return bytes_field(1, category)


class GeositeTests(unittest.TestCase):
    def test_domain_types_and_other_categories(self):
        irrelevant = bytes_field(1, bytes_field(1, b"OTHER"))
        data = irrelevant + geosite([
            (2, "ads.example"),
            (2, "ADS.EXAMPLE"),
            (3, "exact.example"),
            (0, "tracker.example"),
            (1, r"^beacon\d+\.example$"),
        ])
        domains, other = update.geosite_category(data)
        self.assertEqual(domains, {"ads.example"})
        self.assertEqual(other, {
            "|exact.example^", r"/tracker\.example/", r"/^beacon\d+\.example$/",
        })

    def test_rejects_truncated_or_unknown_data(self):
        with self.assertRaises(ValueError):
            update.geosite_category(b"\x0a\x05x")
        with self.assertRaises(ValueError):
            update.geosite_category(geosite([(4, "bad.example")]))
        with self.assertRaises(ValueError):
            update.geosite_category(b"")

    def test_source_filter_validation_and_deduplication(self):
        data = b"! comment\n||ads.example^\n||ADS.EXAMPLE^\n||api.ads.example^\n"
        domains = update.adblock_domains(data, "test")
        self.assertEqual(domains, {"ads.example", "api.ads.example"})
        self.assertEqual(update.without_redundant_subdomains(domains), ["ads.example"])
        with self.assertRaises(ValueError):
            update.adblock_domains(b"<html>bad response</html>", "test")
        invalid = f"||{'a' * 64}.example^\n".encode()
        with self.assertRaises(ValueError):
            update.adblock_domains(invalid, "test")
        warning = io.StringIO()
        with redirect_stderr(warning):
            self.assertEqual(update.adblock_domains(invalid + b"||valid.example^\n", "test", skip_invalid=True),
                             {"valid.example"})
        self.assertIn("Skipped 1 invalid domains", warning.getvalue())
        with self.assertRaises(ValueError):
            update.adblock_domains(invalid, "test", skip_invalid=True)

    def test_hosts_rules_keep_exact_and_subdomain_matching_separate(self):
        domains, exact = update.hosts_domains(
            b"# comment\n0.0.0.0 EXACT.example\n127.0.0.1 exact.example\n||tree.example^\n",
            "test",
        )
        self.assertEqual(domains, {"tree.example"})
        self.assertEqual(exact, {"exact.example"})
        with self.assertRaises(ValueError):
            update.hosts_domains(b"1.2.3.4 unexpected.example\n", "test")
        with self.assertRaises(ValueError):
            update.hosts_domains(b"# empty\n", "test")


class UpdateTests(unittest.TestCase):
    def test_profiles_include_previous_levels_and_remove_duplicates(self):
        source = geosite([(2, "ads.example"), (2, "sub.ads.example"),
                          (3, "geo-exact.example")])
        feeds = {
            update.GEOSITE_URL: source,
            update.SHADOW_URL: b"||tracker.example^\n||ads.example^\n",
            update.FROGEYE_URL: b"0.0.0.0 exact.tracker.example\n0.0.0.0 frogeye.example\n0.0.0.0 covered.example\n",
            update.ZACH_URL: b"0.0.0.0 zach.example\n||wild.example^\n",
            update.OISD_URL: b"||oisd.example^\n||covered.example^\n",
            update.ONEHOSTS_URL: b"||onehosts.example^\n||oisd.example^\n",
            update.BAD_HOSTS_URL: b"||bad-hosts.example^\n||onehosts.example^\n",
            update.HAGEZI + "light.txt": b"||light.example^\n||ads.example^\n",
            update.HAGEZI + "multi.txt": b"||medium.example^\n",
            update.HAGEZI + "pro.txt": b"||high.example^\n",
            update.HAGEZI + "ultimate.txt": b"||full.example^\n",
            update.HAGEZI + "native.apple.txt": b"||device.example^\n",
        }
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            with patch.object(update, "OUTPUT_DIR", output), \
                 patch.object(update, "NATIVE_TRACKERS", ("apple",)), \
                 patch.object(update, "download", side_effect=feeds.__getitem__):
                update.update()
                first_run = {p.name: p.read_bytes() for p in output.iterdir()}
                update.update()
                self.assertEqual(first_run, {p.name: p.read_bytes() for p in output.iterdir()})
            self.assertEqual(len(first_run), 6)
            expected_hash = hashlib.sha256(source).hexdigest()
            self.assertIn(f"! GeoSite SHA256: {expected_hash}", first_run["geosite-ads.txt"].decode())
            self.assertNotIn("GeoSite SHA256", first_run["trackers.txt"].decode())
            rules = {}
            for name, content in first_run.items():
                lines = content.decode().splitlines()
                entries = [line for line in lines if line.startswith("|")]
                self.assertEqual(len(entries), len(set(entries)))
                self.assertNotIn("||sub.ads.example^", entries)
                rules[name] = set(entries)
            self.assertEqual(rules["geosite-ads.txt"], {"||ads.example^", "|geo-exact.example^"})
            self.assertLess(rules["lite.txt"], rules["medium.txt"])
            self.assertLess(rules["medium.txt"], rules["high.txt"])
            self.assertLess(rules["high.txt"], rules["full.txt"])
            self.assertIn("|frogeye.example^", rules["trackers.txt"])
            self.assertIn("|zach.example^", rules["full.txt"])
            self.assertIn("||wild.example^", rules["trackers.txt"])
            self.assertNotIn("|exact.tracker.example^", rules["trackers.txt"])
            self.assertIn("|covered.example^", rules["trackers.txt"])
            self.assertNotIn("|covered.example^", rules["full.txt"])
            self.assertIn("||covered.example^", rules["full.txt"])
            self.assertIn("||onehosts.example^", rules["full.txt"])
            self.assertIn("||bad-hosts.example^", rules["full.txt"])
            self.assertNotIn("||onehosts.example^", rules["high.txt"])
            self.assertIn("Copyright (c) 2019 Geoffrey", first_run["trackers.txt"].decode())
            self.assertIn("Copyright 2026 Zachariah", first_run["full.txt"].decode())
            self.assertIn("Copyright (c) 2018 Perflyst", first_run["trackers.txt"].decode())
            self.assertIn("Copyright (c) 2023 cenk", first_run["full.txt"].decode())

    def test_failed_download_does_not_replace_published_files(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            previous = output / "geosite-ads.txt"
            previous.write_text("previous data", encoding="utf-8")
            with patch.object(update, "OUTPUT_DIR", output), \
                 patch.object(update, "download", side_effect=[geosite([(2, "ads.example")]), OSError("offline")]):
                with self.assertRaises(OSError):
                    update.update()
            self.assertEqual(previous.read_text(encoding="utf-8"), "previous data")


if __name__ == "__main__":
    unittest.main()
