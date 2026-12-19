"""Deterministic local lab scaffold; executes no VM and proves no security property."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import SafeArgumentParser
from lab import offline_baseline, stdio_baseline, wire_reference
from lab.topology import TOPOLOGY_V1, canonical_bytes, topology_digest, validate_topology

SCENARIOS = tuple(f"L{i:02d}" for i in range(1, 13))


def _wire_check():
    """Fixed synthetic framing assertions; never interprets tool arguments."""
    valid = (b'{"jsonrpc":"2.0","id":1,"method":"tools/call",'
             b'"params":{"name":"fixture","arguments":{}}}\n')
    metadata = wire_reference.decode_frame(valid)
    rejected = 0
    for raw in (b"\xef\xbb\xbf{}\n", b"x" * (wire_reference.MAX_FRAME + 1) + b"\n"):
        try:
            wire_reference.decode_frame(raw)
        except ValueError:
            rejected += 1
    checks = {
        "valid_request_metadata": metadata == {"kind": "request", "id": 1,
                                                "method": "tools/call"},
        "bom_and_oversize_rejected": rejected == 2,
    }
    return {"schema_version": 1, "scope": "synthetic_wire_framing", "checks": checks}


def _record(identifier, report):
    # Existing baselines wrap their deterministic evidence in a report envelope.
    evidence = report["evidence"] if isinstance(report, dict) and "evidence" in report else report
    checks = evidence.get("checks") if isinstance(evidence, dict) else None
    if not isinstance(checks, dict) or not checks:
        raise ValueError("invalid local check evidence")
    return {"id": identifier,
            "status": "pass" if all(checks.values()) else "fail",
            "digest_sha256": hashlib.sha256(canonical_bytes(evidence)).hexdigest()}


def run_local_checks():
    """Run only repository-owned synthetic fixtures; record deterministic digests."""
    outputs = (("L01-L03", offline_baseline.run()),
               ("STDIO", stdio_baseline.run_baseline()),
               ("WIRE", _wire_check()))
    return [_record(identifier, evidence) for identifier, evidence in outputs]


def build_bundle():
    """Local evidence bundle; every VM scenario remains explicitly unexecuted."""
    topology = validate_topology(TOPOLOGY_V1)
    checks = run_local_checks()
    bundle = {
        "schema_version": 1,
        "scope": "local_lab_scaffold",
        "topology": topology,
        "topology_sha256": topology_digest(topology),
        "local_checks": checks,
        "scenarios": [{"id": sid, "status": "not_run",
                       "started_utc": None, "ended_utc": None,
                       "baseline_sha256": None, "candidate_sha256": None,
                       "witness_sha256": None, "blocked_by": "vm_execution"}
                      for sid in SCENARIOS],
        "vm_execution_verified": False,
        "runtime_protection_validated": False,
        "human_acceptance_verified": False,
        "certification_claim": False,
    }
    bundle["sha256"] = hashlib.sha256(canonical_bytes(bundle)).hexdigest()
    return bundle


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.parse_args()
    bundle = build_bundle()
    print(json.dumps(bundle, sort_keys=True, ensure_ascii=True, indent=2))
    return 0 if all(item["status"] == "pass" for item in bundle["local_checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
