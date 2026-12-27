"""The real-world study: run CryptoSunset's engine on real certificates and count.

    python research/study.py --ccadb CCADB.pem --corpus CORPUS [--windows] [--out study.json]

Three populations, kept apart because they answer different questions:
  CAs      every CA certificate in the CCADB (all publicly trusted CAs)
  leaves   a random sample of real website certificates from public CT logs
  windows  this computer's own certificate stores
Everything is computed by cryptosunset.py itself (standard library only).
"""
import argparse
import collections
import datetime
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cryptosunset as cs  # noqa: E402
from scale import peak_mb  # noqa: E402

TODAY, CUTOFF = datetime.date(2026, 12, 27), datetime.date(2031, 1, 1)
DEPRECATED, DISALLOWED = datetime.date(2030, 12, 31), datetime.date(2035, 12, 31)


def pct(a, b):
    return "%.1f%%" % (100.0 * a / b) if b else "n/a"


def top(c):
    seen, t = set(), c
    while t["parent"] and t["id"] not in seen:
        seen.add(t["id"])
        t = t["parent"]
    return t


def ca_stats(cas):
    live = [c for c in cas if c["end"] >= TODAY]
    classical = [c for c in live if c["key"]["status"] == "classical"]
    by_key = collections.defaultdict(list)
    for c in live:
        by_key[c["key"]["id"]].append(c)
    reused = {k: v for k, v in by_key.items() if len({c["start"] for c in v}) > 1}
    return {
        "ca_certificates": len(cas), "unexpired": len(live),
        "roots_unexpired": sum(c["root"] for c in live),
        "key_types_unexpired": collections.Counter(c["key"]["name"] for c in live).most_common(),
        "post_quantum_unexpired": sum(c["key"]["status"] == "post-quantum" for c in live),
        "classical_valid_after_2030": sum(c["end"] > DEPRECATED for c in classical),
        "classical_valid_after_2035": sum(c["end"] > DISALLOWED for c in classical),
        "classical_valid_after_2035_pct": pct(sum(c["end"] > DISALLOWED for c in classical), len(classical)),
        "latest_expiry": str(max(c["end"] for c in live)) if live else None,
        "keys_reused_across_ca_certificates": len(reused),
        "ca_certificates_sharing_a_reused_key": sum(len(v) for v in reused.values()),
        "outlive_their_proven_issuer": sum(1 for c in live if c["parent"] and c["proof"] == "signature" and c["end"] > c["parent"]["end"]),
        "proven_by_signature": sum(c["proof"] == "signature" for c in live if not c["root"]),
        "not_linked": sum(c["proof"] is None for c in live if not c["root"]),
        "weak_today_sha1_or_md5_signed_non_root": sum(1 for c in live if not c["root"] and cs.sig_hash(c) in ("sha1", "md5")),
    }


def leaf_stats(leaves):
    live = [c for c in leaves if c["end"] >= TODAY]
    days = sorted((c["end"] - c["start"]).days for c in live)
    linked = [c for c in live if c["proof"] == "signature"]
    tops = [top(c) for c in linked]
    root_after_2035 = sum(t["root"] and t["end"] > DISALLOWED for t in tops)
    any_ca_after_2035 = 0
    for c in linked:
        p, seen = c["parent"], set()
        while p and p["id"] not in seen:
            seen.add(p["id"])
            if p["end"] > DISALLOWED and p["key"]["status"] == "classical":
                any_ca_after_2035 += 1
                break
            p = p["parent"]
    spki = collections.defaultdict(set)
    for c in leaves:
        spki[c["key"]["id"]].add((c["subject"], c["start"]))
    reuse = [v for v in spki.values() if len({s for s, _ in v}) < len(v) and len({d for _, d in v}) > 1]
    return {
        "certificates": len(leaves), "unexpired": len(live),
        "key_types": collections.Counter(c["key"]["name"] for c in live).most_common(8),
        "post_quantum": sum(c["key"]["status"] == "post-quantum" for c in live),
        "lifetime_days_median": days[len(days) // 2] if days else None,
        "lifetime_days_max": days[-1] if days else None,
        "expire_before_2031": pct(sum(c["end"] < CUTOFF for c in live), len(live)),
        "issuer_proven_by_signature": pct(len(linked), len(live)),
        "chain_reaches_a_root": pct(sum(t["root"] for t in tops), len(linked)),
        "under_a_root_valid_after_2035": pct(root_after_2035, len(linked)),
        "under_any_classical_ca_valid_after_2035": pct(any_ca_after_2035, len(linked)),
        "same_key_in_a_later_certificate_for_same_name": len(reuse),
        "weak_rsa_under_2048": sum(1 for c in live if c["key"]["bits"] and c["key"]["bits"] < 2048),
        "sha1_or_md5_signed": sum(1 for c in live if cs.sig_hash(c) in ("sha1", "md5")),
        "top_issuers": collections.Counter(c["issuer"] for c in live).most_common(10),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ccadb", required=True)
    ap.add_argument("--corpus")
    ap.add_argument("--windows", action="store_true")
    ap.add_argument("--out", default="study.json")
    a = ap.parse_args()
    out, t0 = {}, time.time()
    inv = cs.Inventory()
    inv.walk(a.ccadb)
    ca_ids = set(inv.certs)
    if a.corpus:
        inv.walk(os.path.join(a.corpus, "leaves"))
    t1 = time.time()
    certs = list(inv.certs.values())
    print("read %d certificates in %.0fs, peak %.0f MB" % (len(certs), t1 - t0, peak_mb()), flush=True)
    cs.judge(certs, TODAY, CUTOFF)
    t2 = time.time()
    print("linked and judged in %.0fs, peak %.0f MB" % (t2 - t1, peak_mb()), flush=True)
    out["run"] = {"certificates": len(certs), "read_seconds": round(t1 - t0), "link_judge_seconds": round(t2 - t1),
                  "per_second": round(len(certs) / max(t2 - t0, 1)), "peak_memory_mb": round(peak_mb()),
                  "not_read": len(inv.skipped), "date": str(TODAY)}
    out["public_cas"] = ca_stats([inv.certs[i] for i in ca_ids])
    if a.corpus:
        out["web_certificates"] = leaf_stats([c for i, c in inv.certs.items() if i not in ca_ids and not c["is_ca"]])
    if a.windows:
        w = cs.Inventory()
        w.windows()
        wc = list(w.certs.values())
        cs.judge(wc, TODAY, CUTOFF)
        live = [c for c in wc if c["end"] >= TODAY and c["key"]["status"] == "classical"]
        out["this_computer"] = {"certificates": len(wc), "unexpired_classical": len(live),
                                "valid_after_2035": sum(c["end"] > DISALLOWED for c in live),
                                "groups": collections.Counter(c["group"] for c in wc).most_common()}
    with open(a.out, "w") as fh:
        json.dump(out, fh, indent=1, default=str)
    print(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    main()
