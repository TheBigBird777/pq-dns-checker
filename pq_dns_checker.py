#!/usr/bin/env python3
"""pq-dns-checker: check a domain's DNSSEC posture for post-quantum readiness.

Stdlib only. Live mode shells out to `dig`; all parsing is pure functions
of dig output text, so it is fully testable offline.

Honest core finding: there is currently NO standardised post-quantum
DNSSEC algorithm. Every algorithm in the map below is broken by a
cryptographically relevant quantum computer (Shor's algorithm against
RSA, ECDSA and EdDSA). The practical mitigations today are algorithm
agility (being able to roll algorithms quickly) and short signature
lifetimes — not a PQ replacement that does not exist yet.

Exit codes: 0 = check ran and DNSSEC is deployed, 1 = DNSSEC absent,
2 = lookup error (dig missing / timed out / failed, or NXDOMAIN).
"""
import argparse
import json
import subprocess
import sys

# IANA DNSSEC algorithm numbers -> name. All are quantum-vulnerable.
ALGORITHMS = {
    5: "RSASHA1",
    7: "RSASHA1-NSEC3",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

_KNOWN_TYPES = {"DS", "DNSKEY", "TLSA", "RRSIG", "CNAME", "A", "AAAA",
                "NS", "SOA", "NSEC", "NSEC3", "CDS", "CDNSKEY"}


def algorithm_info(number):
    """Info for one algorithm number; unknown numbers are reported, not hidden."""
    name = ALGORITHMS.get(number)
    if name is None:
        return {"number": number, "name": f"UNKNOWN-{number}",
                "quantum_vulnerable": None}
    return {"number": number, "name": name, "quantum_vulnerable": True}


def _logical_lines(text):
    """Yield record lines: comments/headers dropped, (...) groups joined.

    dig prints headers and section markers as ';' comments. Zone-style
    parenthesised multi-line rdata is joined into one logical line.
    """
    buf, depth = "", 0
    for raw in text.splitlines():
        line = raw.strip()
        if not buf and (not line or line.startswith(";")):
            continue
        depth += line.count("(") - line.count(")")
        buf = f"{buf} {line}".strip() if buf else line
        if depth <= 0:
            yield buf.replace("(", " ").replace(")", " ")
            buf, depth = "", 0
    if buf:
        yield buf.replace("(", " ").replace(")", " ")


def _rdata(text, rtype):
    """Yield rdata token lists for records of `rtype` in dig output.

    Handles full section output (name TTL IN TYPE rdata), +noall +answer
    output (same shape, no headers), and +short output (bare rdata, no
    name/class/type at all). The record type is the FIRST known type
    token on the line, so an `RRSIG DNSKEY ...` line is an RRSIG record
    and is correctly ignored when looking for DNSKEY, and CNAME records
    preceding the answer are ignored too.
    """
    for line in _logical_lines(text):
        tokens = line.split()
        type_at = next((i for i, t in enumerate(tokens)
                        if t.upper() in _KNOWN_TYPES), None)
        if type_at is None:
            # +short form: bare rdata. Caller validates the field shape.
            yield tokens
        elif tokens[type_at].upper() == rtype:
            yield tokens[type_at + 1:]


def _ints(tokens, count):
    """First `count` tokens as ints, or None if they are not all ints."""
    try:
        return [int(t) for t in tokens[:count]]
    except (ValueError, IndexError):
        return None


def parse_ds(text):
    """Parse DS records: [{key_tag, algorithm, digest_type, digest, ...info}]."""
    out = []
    for rdata in _rdata(text, "DS"):
        nums = _ints(rdata, 3)
        if nums is None or len(rdata) < 4:
            continue  # malformed / not actually a DS rdata — skip, never crash
        key_tag, alg, digest_type = nums
        out.append({"key_tag": key_tag, "algorithm": alg,
                    "digest_type": digest_type,
                    "digest": "".join(rdata[3:]),
                    **algorithm_info(alg)})
    return out


def parse_dnskey(text):
    """Parse DNSKEY records: [{flags, protocol, algorithm, key, ...info}]."""
    out = []
    for rdata in _rdata(text, "DNSKEY"):
        nums = _ints(rdata, 3)
        if nums is None or len(rdata) < 4:
            continue
        flags, protocol, alg = nums
        out.append({"flags": flags, "protocol": protocol, "algorithm": alg,
                    "key": "".join(rdata[3:]), **algorithm_info(alg)})
    return out


def parse_tlsa(text):
    """Parse TLSA records: [{usage, selector, matching_type, cert_data}]."""
    out = []
    for rdata in _rdata(text, "TLSA"):
        nums = _ints(rdata, 3)
        if nums is None or len(rdata) < 4:
            continue
        usage, selector, matching_type = nums
        out.append({"usage": usage, "selector": selector,
                    "matching_type": matching_type,
                    "cert_association_data": "".join(rdata[3:])})
    return out


def dns_status(*texts):
    """First `status: X` found in any dig output (NOERROR, NXDOMAIN, ...)."""
    for text in texts:
        for line in text.splitlines():
            if "status:" in line:
                return line.split("status:", 1)[1].split(",", 1)[0].strip()
    return None


#: Resolver statuses that mean "we could not find out", not "no DNSSEC".
ERROR_STATUSES = {"SERVFAIL", "REFUSED", "FORMERR", "NOTIMP"}


def build_report(domain, ds_text, dnskey_text, tlsa_text):
    """Build the full report dict from raw dig outputs. Pure function."""
    ds = parse_ds(ds_text)
    dnskeys = parse_dnskey(dnskey_text)
    tlsa = parse_tlsa(tlsa_text)
    status = dns_status(ds_text, dnskey_text, tlsa_text)
    lookup_error = status in ERROR_STATUSES

    # Unique algorithms across DS + DNSKEY, in numeric order.
    algs = {}
    for rec, source in [(r, "DS") for r in ds] + [(r, "DNSKEY") for r in dnskeys]:
        entry = algs.setdefault(rec["algorithm"], algorithm_info(rec["algorithm"]))
        entry.setdefault("sources", [])
        if source not in entry["sources"]:
            entry["sources"].append(source)
    algorithms = [algs[n] for n in sorted(algs)]

    dnssec_present = bool(ds or dnskeys)
    findings = []
    if lookup_error:
        findings.append(f"The resolver returned {status}; the DNSSEC "
                        "posture could not be determined. This is a lookup "
                        "failure, not evidence that DNSSEC is absent — try "
                        "another resolver.")
    elif status == "NXDOMAIN":
        findings.append(f"{domain} does not exist (NXDOMAIN); "
                        "there is no DNSSEC posture to assess.")
    elif not dnssec_present:
        findings.append("DNSSEC not deployed: no DS or DNSKEY records found. "
                        "Responses are unauthenticated — a distinct risk from, "
                        "and in practice more urgent than, quantum exposure.")
    if dnssec_present:
        findings.append(
            "All current DNSSEC algorithms are quantum-vulnerable (Shor's "
            "algorithm breaks RSA, ECDSA and EdDSA). There is currently no "
            "standardised post-quantum DNSSEC algorithm; monitor IETF PQ "
            "DNSSEC work. Practical mitigations today: algorithm agility "
            "and short signature lifetimes.")
    findings.append("TLSA (DANE) present: TLSA records published for "
                    "_443._tcp." if tlsa else
                    "TLSA (DANE) absent: no TLSA records for _443._tcp.")

    if lookup_error:
        verdict = (f"LOOKUP ERROR for {domain}: resolver returned {status}; "
                   "DNSSEC posture undetermined.")
    elif status == "NXDOMAIN":
        verdict = f"NXDOMAIN: {domain} does not exist."
    elif not dnssec_present:
        verdict = (f"DNSSEC NOT DEPLOYED for {domain}: no DS/DNSKEY records; "
                   "TLSA " + ("present." if tlsa else "absent."))
    else:
        names = ", ".join(f"{a['name']} ({a['number']})" for a in algorithms)
        verdict = (f"DNSSEC deployed for {domain} using {names} — all "
                   "quantum-vulnerable; no standardised PQ DNSSEC algorithm "
                   "exists yet; TLSA " + ("present." if tlsa else "absent."))

    return {
        "domain": domain,
        "dns_status": status,
        "lookup_error": lookup_error,
        "dnssec_present": dnssec_present,
        "algorithms": algorithms,
        "ds_records": ds,
        "dnskey_records": dnskeys,
        "tlsa_present": bool(tlsa),
        "tlsa_records": tlsa,
        "findings": findings,
        "summary": verdict,
        "verdict": verdict,
    }


def exit_code_for(report):
    """0 = DNSSEC deployed, 1 = DNSSEC absent, 2 = NXDOMAIN/lookup error."""
    if report.get("lookup_error") or report.get("dns_status") == "NXDOMAIN":
        return 2
    return 0 if report["dnssec_present"] else 1


class DigError(Exception):
    pass


def run_dig(args, timeout=10):
    """Run dig and return stdout text; raise DigError on any failure."""
    try:
        proc = subprocess.run(["dig", *args], capture_output=True, text=True,
                              timeout=timeout)
    except FileNotFoundError:
        raise DigError("`dig` not found — install dnsutils / bind-tools "
                       "to use live mode.")
    except subprocess.TimeoutExpired:
        raise DigError(f"dig timed out after {timeout}s for {' '.join(args)}")
    if proc.returncode != 0 and "status:" not in proc.stdout:
        raise DigError(f"dig failed (exit {proc.returncode}) for "
                       f"{' '.join(args)}: {proc.stderr.strip()}")
    return proc.stdout


def check_domain(domain, timeout=10):
    """Live check: three dig lookups, then the pure report builder."""
    ds = run_dig(["DS", domain], timeout)
    dnskey = run_dig(["+dnssec", "DNSKEY", domain], timeout)
    tlsa = run_dig(["TLSA", f"_443._tcp.{domain}"], timeout)
    return build_report(domain, ds, dnskey, tlsa)


def format_text(report):
    lines = [f"Domain: {report['domain']}"]
    if report["dns_status"]:
        lines.append(f"DNS status: {report['dns_status']}")
    present = ("unknown (lookup error)" if report.get("lookup_error")
               else "yes" if report["dnssec_present"] else "no")
    lines.append(f"DNSSEC present: {present}")
    if report["algorithms"]:
        lines.append("Algorithms:")
        for a in report["algorithms"]:
            vuln = ("quantum-vulnerable" if a["quantum_vulnerable"] is True
                    else "quantum status unknown" if a["quantum_vulnerable"] is None
                    else "not quantum-vulnerable")
            lines.append(f"  - {a['number']} {a['name']}: {vuln} "
                         f"(via {'+'.join(a['sources'])})")
    lines.append(f"TLSA (DANE) present: {'yes' if report['tlsa_present'] else 'no'}")
    for r in report["tlsa_records"]:
        lines.append(f"  - TLSA usage={r['usage']} selector={r['selector']} "
                     f"matching_type={r['matching_type']}")
    lines.append("Findings:")
    lines += [f"  - {f}" for f in report["findings"]]
    lines.append(f"Verdict: {report['verdict']}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Check a domain's DNSSEC post-quantum readiness.")
    ap.add_argument("domain")
    ap.add_argument("--json", action="store_true", help="print JSON report")
    ap.add_argument("--timeout", type=float, default=10,
                    help="per-lookup dig timeout in seconds (default 10)")
    args = ap.parse_args(argv)
    # shortcut: no IDNA/punycode handling — dig accepts the names users
    # type for the common cases; revisit if IDN domains become a real use.
    domain = args.domain.strip().rstrip(".").lower()
    if not domain or "." not in domain or " " in domain:
        print(f"error: {args.domain!r} does not look like a domain",
              file=sys.stderr)
        return 2
    try:
        report = check_domain(domain, timeout=args.timeout)
    except DigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else format_text(report))
    return exit_code_for(report)


if __name__ == "__main__":
    sys.exit(main())
