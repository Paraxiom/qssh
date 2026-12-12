#!/usr/bin/env python3
"""Cuts NIST's three SLH-DSA ACVP files down to qssh's parameter set.

    python3 tests/vectors/slh-dsa-sha2-128s/extract.py <directory with the three json-files directories>

Kept: SLH-DSA-SHA2-128s, the external interface, pure (no pre-hash): every key generation
case, every deterministic signature case, every verification case. Every value kept is
copied unchanged. See README.md in this directory for the source and its checksums.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SET = "SLH-DSA-SHA2-128s"
SOURCES = {
    "SLH-DSA-keyGen-FIPS205": "d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920",
    "SLH-DSA-sigGen-FIPS205": "62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba",
    "SLH-DSA-sigVer-FIPS205": "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792",
}
FIELDS = {
    "SLH-DSA-keyGen-FIPS205": ("tcId", "skSeed", "skPrf", "pkSeed", "sk", "pk"),
    "SLH-DSA-sigGen-FIPS205": ("tcId", "sk", "pk", "message", "context", "signature"),
    "SLH-DSA-sigVer-FIPS205": ("tcId", "pk", "message", "context", "signature", "testPassed", "reason"),
}


def wanted(name, group):
    if group.get("parameterSet") != SET:
        return False
    if name == "SLH-DSA-keyGen-FIPS205":
        return True
    if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
        return False
    return name != "SLH-DSA-sigGen-FIPS205" or group.get("deterministic") is True


def main(source_dir):
    for name, digest in SOURCES.items():
        raw = open(os.path.join(source_dir, name, "internalProjection.json"), "rb").read()
        got = hashlib.sha256(raw).hexdigest()
        if got != digest:
            sys.exit(f"{name}: SHA-256 is {got}, expected {digest}")
        full = json.loads(raw)
        groups = []
        for group in full["testGroups"]:
            if not wanted(name, group):
                continue
            kept = {k: v for k, v in group.items() if k != "tests"}
            kept["tests"] = [{k: t[k] for k in FIELDS[name]} for t in group["tests"]]
            groups.append(kept)
        out = {k: v for k, v in full.items() if k != "testGroups"}
        out["testGroups"] = groups
        path = os.path.join(HERE, name + ".json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
            f.write("\n")
        print(f"{name}: {sum(len(g['tests']) for g in groups)} cases in {len(groups)} group(s), {os.path.getsize(path)} bytes")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
