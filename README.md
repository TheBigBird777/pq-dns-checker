# pq-dns-checker

Check a domain's **DNSSEC posture for post-quantum readiness**: which
DNSSEC signing algorithms it uses, whether they are quantum-vulnerable,
whether DNSSEC is deployed at all, and whether TLSA (DANE) records are
published for HTTPS.

The honest headline finding: **there is currently no standardised
post-quantum DNSSEC algorithm.** Every DNSSEC algorithm in use today —
RSA, ECDSA and EdDSA variants — is broken by a cryptographically
relevant quantum computer running Shor's algorithm. This tool does not
invent a PQ replacement; it tells you exactly which algorithms you are
exposed on, so you can plan for algorithm agility and short signature
lifetimes, and follow the IETF's PQ DNSSEC work as it matures.

Standard-library-only Python 3.10+. Live mode shells out to `dig`;
parsing is pure functions of dig output text, so the test suite runs
fully offline.

## Usage

```bash
python3 pq_dns_checker.py example.com
python3 pq_dns_checker.py example.com --json
python3 pq_dns_checker.py example.com --timeout 5
```

Sample output (a DNSSEC-signed domain with DS algorithm 13, a DNSKEY
with algorithm 8, and TLSA published):

```text
Domain: example.com
DNS status: NOERROR
DNSSEC present: yes
Algorithms:
  - 8 RSASHA256: quantum-vulnerable (via DNSKEY)
  - 13 ECDSAP256SHA256: quantum-vulnerable (via DS)
TLSA (DANE) present: yes
  - TLSA usage=3 selector=1 matching_type=1
Findings:
  - All current DNSSEC algorithms are quantum-vulnerable (Shor's algorithm breaks RSA, ECDSA and EdDSA). There is currently no standardised post-quantum DNSSEC algorithm; monitor IETF PQ DNSSEC work. Practical mitigations today: algorithm agility and short signature lifetimes.
  - TLSA (DANE) present: TLSA records published for _443._tcp.
Verdict: DNSSEC deployed for example.com using RSASHA256 (8), ECDSAP256SHA256 (13) — all quantum-vulnerable; no standardised PQ DNSSEC algorithm exists yet; TLSA present.
```

With `--json` the same report is printed as a JSON object with
`domain`, `dns_status`, `lookup_error`, `dnssec_present`, `algorithms`
(each with `number`, `name`, `quantum_vulnerable`, `sources`),
`ds_records`, `dnskey_records`, `tlsa_present`, `tlsa_records`,
`findings`, and `summary`/`verdict`.

## What it checks

| Lookup | What is extracted |
|---|---|
| `dig DS <domain>` | DS key tag, algorithm number, digest type and digest |
| `dig +dnssec DNSKEY <domain>` | DNSKEY flags, protocol, algorithm number (RRSIG records in the response are ignored, not mistaken for keys) |
| `dig TLSA _443._tcp.<domain>` | TLSA presence (DANE) plus usage / selector / matching-type fields |

Three situations are kept strictly distinct, because they mean
different things:

- **DNSSEC deployed** — and every algorithm found is quantum-vulnerable.
- **DNSSEC not deployed** (NOERROR, no DS/DNSKEY) — responses are
  unauthenticated today; a separate and more immediate risk than PQ.
- **Lookup failure** (NXDOMAIN, or a resolver status of SERVFAIL /
  REFUSED / FORMERR / NOTIMP) — the posture is *unknown*, never
  reported as "not deployed".

## Algorithm table (IANA DNSSEC algorithm numbers)

| # | Name | Quantum-vulnerable |
|---|---|---|
| 5 | RSASHA1 | Yes — Shor (RSA) |
| 7 | RSASHA1-NSEC3 | Yes — Shor (RSA) |
| 8 | RSASHA256 | Yes — Shor (RSA) |
| 10 | RSASHA512 | Yes — Shor (RSA) |
| 13 | ECDSAP256SHA256 | Yes — Shor (ECDSA) |
| 14 | ECDSAP384SHA384 | Yes — Shor (ECDSA) |
| 15 | ED25519 | Yes — Shor (EdDSA) |
| 16 | ED448 | Yes — Shor (EdDSA) |

Unknown algorithm numbers are reported as `UNKNOWN-<n>` with quantum
status `null` rather than being silently dropped or guessed at.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Check ran and DNSSEC is deployed (the report still flags the PQ exposure — the exit code reflects deployment, not quantum safety) |
| 1 | Check ran and DNSSEC is absent |
| 2 | Lookup error: invalid domain argument, `dig` missing / timed out / failed, NXDOMAIN, or a resolver error status |

## Tests

Fully offline — canned dig output fixtures only, no network, no `dig`
binary needed:

```bash
python3 test_pq_dns_checker.py
```

19 tests cover: DS/DNSKEY/TLSA parsing and field extraction; mixed
multiple DS records with algorithm de-duplication across DS + DNSKEY;
CNAME chains preceding the answer; `+noall +answer` and `+short` dig
forms; parenthesised multi-line records; RRSIG lines in `+dnssec`
output; lowercase record types; unknown algorithm numbers; malformed
and empty input (never crashes); empty-NOERROR vs NXDOMAIN vs
REFUSED/SERVFAIL report semantics; the exit-code scheme; JSON
serialisability; and the exact honest-PQ-finding wording.

## Honest limits

- **No PQ DNSSEC algorithm exists yet.** Nothing this tool can report
  will make a domain "post-quantum safe" today; anyone selling one is
  ahead of the standard.
- **Live mode needs `dig`** (Debian/Ubuntu: `dnsutils`; RHEL/Fedora:
  `bind-utils`). Tests do not.
- **Results are resolver-dependent.** Your resolver's answers (and its
  REFUSED/SERVFAIL moods) are what you get; a validating resolver, a
  filtered resolver and a public resolver can legitimately differ. The
  tool surfaces the DNS status so this is visible, not hidden.
- Only the `_443._tcp` TLSA name is checked (HTTPS); SMTP/other DANE
  names are out of scope.
- Signature validity is not re-verified — the tool reports what is
  published and which algorithms it uses; full chain-of-trust
  validation is your resolver's job (`ad` flag / `delv`).

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
