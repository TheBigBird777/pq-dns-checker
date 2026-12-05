#!/usr/bin/env python3
"""Offline tests for pq_dns_checker. Plain unittest, canned dig fixtures
only — no network, no dig binary required. Run: python3 test_pq_dns_checker.py
"""
import json
import unittest

from pq_dns_checker import (ALGORITHMS, algorithm_info, build_report,
                            dns_status, exit_code_for, format_text,
                            parse_dnskey, parse_ds, parse_tlsa)

HEADER = """; <<>> DiG 9.18.28 <<>> DS {q}
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: {status}, id: 12345
;; flags: qr rd ra ad; QUERY: 1, ANSWER: {n}, AUTHORITY: 0, ADDITIONAL: 1

;; QUESTION SECTION:
;{q}. IN DS

;; ANSWER SECTION:
"""

DS_13 = HEADER.format(q="example.com", status="NOERROR", n=1) + \
    "example.com. 3600 IN DS 2371 13 2 1F2E3D4C5B6A7988010203040506070809" \
    "0A0B0C0D0E0F1011121314151617181920212223242526\n"

DNSKEY_8 = HEADER.format(q="example.com", status="NOERROR", n=1).replace(
    "DS", "DNSKEY") + \
    "example.com. 3600 IN DNSKEY 257 3 8 AwEAAaBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789==\n"

EMPTY_NOERROR = HEADER.format(q="plain.example", status="NOERROR", n=0)

NXDOMAIN = HEADER.format(q="nope.invalid", status="NXDOMAIN", n=0).replace(
    "ANSWER: 0", "ANSWER: 0") + ";; AUTHORITY SECTION:\n"

TLSA_PRESENT = """_443._tcp.example.com. 3600 IN TLSA 3 1 1 \
ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789
"""

MULTI_DS_MIXED = """example.com. 3600 IN DS 2371 13 2 AAAA1111
example.com. 3600 IN DS 12345 8 2 BBBB2222
example.com. 3600 IN DS 999 13 1 CCCC3333
"""

DNSKEY_WITH_RRSIG = """example.com. 3600 IN RRSIG DNSKEY 13 2 3600 20270101000000 20260101000000 2371 example.com. AbCdEf==
example.com. 3600 IN DNSKEY 257 3 13 PqRsTuVwXyZ==
example.com. 3600 IN DNSKEY 256 3 13 XyZ012==
"""

CNAME_CHAIN = """www.example.com. 300 IN CNAME example.com.
example.com. 3600 IN DS 2371 13 2 DEADBEEF
"""

SHORT_DS = "2371 13 2 DEADBEEFCAFEBABE\n"
NOALL_DNSKEY = "example.com. 3600 IN DNSKEY 257 3 15 AAAAC3NzaC1lZDI1NTE5AAAAI==\n"
NOALL_TLSA_SHORT = "3 0 1 FEDCBA9876543210\n"

MULTILINE_DNSKEY = """example.com. 3600 IN DNSKEY 257 3 14 (
    AbCdEfGh IjKlMnOp
    QrStUvWx Yz== )
"""

MALFORMED = """example.com. 3600 IN DS notanumber 13 2 DEADBEEF
example.com. 3600 IN DS 2371
garbage line with no type and no numbers

; only a comment
"""


class TestParsers(unittest.TestCase):
    def test_a_ds_alg13_named_and_flagged(self):
        recs = parse_ds(DS_13)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["algorithm"], 13)
        self.assertEqual(recs[0]["name"], "ECDSAP256SHA256")
        self.assertIs(recs[0]["quantum_vulnerable"], True)
        self.assertEqual(recs[0]["key_tag"], 2371)
        self.assertEqual(recs[0]["digest_type"], 2)

    def test_b_dnskey_alg8_flagged(self):
        recs = parse_dnskey(DNSKEY_8)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["algorithm"], 8)
        self.assertEqual(recs[0]["name"], "RSASHA256")
        self.assertIs(recs[0]["quantum_vulnerable"], True)
        self.assertEqual(recs[0]["flags"], 257)

    def test_every_mapped_algorithm_is_quantum_vulnerable(self):
        for num, name in ALGORITHMS.items():
            info = algorithm_info(num)
            self.assertEqual(info["name"], name)
            self.assertIs(info["quantum_vulnerable"], True)

    def test_unknown_algorithm_reported_not_hidden(self):
        info = algorithm_info(99)
        self.assertEqual(info["name"], "UNKNOWN-99")
        self.assertIsNone(info["quantum_vulnerable"])
        recs = parse_ds("example.com. 60 IN DS 1 99 2 FF00\n")
        self.assertEqual(recs[0]["name"], "UNKNOWN-99")

    def test_rrsig_lines_are_not_mistaken_for_dnskey(self):
        recs = parse_dnskey(DNSKEY_WITH_RRSIG)
        self.assertEqual(len(recs), 2)
        self.assertTrue(all(r["algorithm"] == 13 for r in recs))

    def test_cname_chain_before_ds(self):
        recs = parse_ds(CNAME_CHAIN)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["algorithm"], 13)
        # And the CNAME line yields no DNSKEY/TLSA records.
        self.assertEqual(parse_dnskey(CNAME_CHAIN), [])
        self.assertEqual(parse_tlsa(CNAME_CHAIN), [])

    def test_short_and_noall_forms(self):
        self.assertEqual(parse_ds(SHORT_DS)[0]["algorithm"], 13)
        self.assertEqual(parse_dnskey(NOALL_DNSKEY)[0]["name"], "ED25519")
        tlsa = parse_tlsa(NOALL_TLSA_SHORT)
        self.assertEqual(tlsa[0]["usage"], 3)
        self.assertEqual(tlsa[0]["matching_type"], 1)

    def test_parenthesised_multiline_dnskey(self):
        recs = parse_dnskey(MULTILINE_DNSKEY)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["algorithm"], 14)
        self.assertEqual(recs[0]["key"], "AbCdEfGhIjKlMnOpQrStUvWxYz==")

    def test_malformed_and_empty_input_never_crash(self):
        self.assertEqual(parse_ds(MALFORMED), [])
        for parser in (parse_ds, parse_dnskey, parse_tlsa):
            self.assertEqual(parser(""), [])
            self.assertEqual(parser("; comment only\n\n"), [])

    def test_lowercase_types_and_missing_ttl(self):
        recs = parse_ds("example.com. in ds 42 10 2 ABCD\n")
        self.assertEqual(recs[0]["name"], "RSASHA512")

    def test_d_tlsa_fields(self):
        recs = parse_tlsa(TLSA_PRESENT)
        self.assertEqual(len(recs), 1)
        self.assertEqual((recs[0]["usage"], recs[0]["selector"],
                          recs[0]["matching_type"]), (3, 1, 1))
        self.assertTrue(recs[0]["cert_association_data"].startswith("ABCDEF"))


class TestReport(unittest.TestCase):
    def test_c_empty_noerror_means_dnssec_not_deployed(self):
        report = build_report("plain.example", EMPTY_NOERROR, EMPTY_NOERROR, "")
        self.assertFalse(report["dnssec_present"])
        self.assertEqual(report["algorithms"], [])
        self.assertIn("DNSSEC not deployed", report["findings"][0])
        self.assertEqual(exit_code_for(report), 1)

    def test_multi_ds_mixed_algorithms_deduped_and_sorted(self):
        report = build_report("example.com", MULTI_DS_MIXED,
                              DNSKEY_WITH_RRSIG, TLSA_PRESENT)
        self.assertEqual([a["number"] for a in report["algorithms"]], [8, 13])
        alg13 = report["algorithms"][1]
        self.assertEqual(sorted(alg13["sources"]), ["DNSKEY", "DS"])
        self.assertTrue(report["dnssec_present"])
        self.assertTrue(report["tlsa_present"])
        self.assertEqual(exit_code_for(report), 0)
        self.assertIn("quantum-vulnerable", report["verdict"])

    def test_d_tlsa_absent(self):
        report = build_report("example.com", DS_13, "", EMPTY_NOERROR)
        self.assertFalse(report["tlsa_present"])
        self.assertEqual(report["tlsa_records"], [])
        self.assertIn("TLSA (DANE) absent", " ".join(report["findings"]))

    def test_nxdomain_is_distinct_from_empty_noerror(self):
        report = build_report("nope.invalid", NXDOMAIN, NXDOMAIN, NXDOMAIN)
        self.assertEqual(report["dns_status"], "NXDOMAIN")
        self.assertFalse(report["dnssec_present"])
        self.assertIn("does not exist", report["verdict"])
        self.assertEqual(exit_code_for(report), 2)
        self.assertEqual(dns_status(EMPTY_NOERROR), "NOERROR")

    def test_resolver_error_is_not_reported_as_no_dnssec(self):
        # Regression: a REFUSED/SERVFAIL answer means "could not find
        # out", never "DNSSEC not deployed".
        for status in ("REFUSED", "SERVFAIL"):
            refused = HEADER.format(q="example.com", status=status, n=0)
            report = build_report("example.com", refused, refused, refused)
            self.assertTrue(report["lookup_error"])
            self.assertIn("LOOKUP ERROR", report["verdict"])
            self.assertNotIn("NOT DEPLOYED", report["verdict"])
            self.assertEqual(exit_code_for(report), 2)

    def test_dnssec_present_via_dnskey_only(self):
        report = build_report("example.com", "", DNSKEY_8, "")
        self.assertTrue(report["dnssec_present"])
        self.assertEqual(report["algorithms"][0]["name"], "RSASHA256")
        self.assertEqual(exit_code_for(report), 0)

    def test_report_is_json_serialisable_and_text_renders(self):
        report = build_report("example.com", DS_13, DNSKEY_8, TLSA_PRESENT)
        json.dumps(report)  # must not raise
        text = format_text(report)
        self.assertIn("ECDSAP256SHA256", text)
        self.assertIn("RSASHA256", text)
        self.assertIn("Verdict:", text)
        self.assertEqual(report["summary"], report["verdict"])

    def test_honest_pq_finding_wording(self):
        report = build_report("example.com", DS_13, "", "")
        joined = " ".join(report["findings"])
        self.assertIn("no standardised post-quantum DNSSEC algorithm", joined)
        self.assertIn("algorithm agility", joined)
        self.assertIn("short signature lifetimes", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
