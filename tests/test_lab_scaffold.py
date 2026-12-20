import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import load_config
from lab import lab_scaffold, offline_baseline, stdio_baseline, wire_reference
from lab.topology import TOPOLOGY_V1, canonical_bytes, topology_digest, validate_topology


class TopologyTests(unittest.TestCase):
    def test_canonical_topology_is_valid_and_deterministic(self):
        normalized = validate_topology(TOPOLOGY_V1)
        self.assertEqual(normalized, TOPOLOGY_V1)
        digest = topology_digest(TOPOLOGY_V1)
        self.assertEqual(digest, hashlib.sha256(canonical_bytes(TOPOLOGY_V1)).hexdigest())
        self.assertEqual(digest, topology_digest(TOPOLOGY_V1))
        self.assertEqual(len(digest), 64)

    def test_rejects_unauthorized_or_ambiguous_fields(self):
        mutations = [
            lambda d: d.update(host="prod.example.invalid"),
            lambda d: d.pop("network"),
            lambda d: d.update(topology_id="vm/prod"),
            lambda d: d.update(schema_version=True),
            lambda d: d["network"].update(nat=True),
            lambda d: d["guests"]["client"].update(vcpu=True),
            lambda d: d["guests"]["client"].update(vcpu=0),
            lambda d: d["guests"]["client"].update(memory_mb=32768),
            lambda d: d["guests"]["client"].update(label="a:b@c"),
            lambda d: d.update(isolation=[]),
            lambda d: d["isolation"].append([]),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                data = copy.deepcopy(TOPOLOGY_V1)
                mutate(data)
                validate_topology(data)


class LocalCheckTests(unittest.TestCase):
    def test_local_checks_pass_with_reproducible_digests(self):
        checks = lab_scaffold.run_local_checks()
        expected = (("L01-L03", offline_baseline.run()["evidence"]),
                    ("STDIO", stdio_baseline.run_baseline()["evidence"]),
                    ("WIRE", lab_scaffold._wire_check()))
        self.assertEqual([item["id"] for item in checks],
                         [identifier for identifier, _ in expected])
        for record, (_, evidence) in zip(checks, expected):
            self.assertEqual(record["status"], "pass")
            self.assertEqual(record["digest_sha256"],
                             hashlib.sha256(canonical_bytes(evidence)).hexdigest())
        self.assertEqual(checks, lab_scaffold.run_local_checks())

    def test_framing_probes_isolate_the_defect(self):
        frames = lab_scaffold._wire_frames()
        metadata = wire_reference.decode_frame(frames["valid"])
        self.assertEqual(wire_reference.decode_frame(frames["bom"][3:]), metadata)
        with self.assertRaises(ValueError):
            wire_reference.decode_frame(frames["bom"])
        self.assertGreater(len(frames["oversize"]), wire_reference.MAX_FRAME + 1)
        with self.assertRaises(ValueError):
            wire_reference.decode_frame(frames["oversize"])
        oversized = load_config(frames["oversize"][:-1])
        self.assertEqual((oversized["jsonrpc"], oversized["id"], oversized["method"]),
                         ("2.0", 1, "tools/call"))
        self.assertIsInstance(oversized["params"], dict)

    def test_evidence_detects_a_framing_guard_regression(self):
        original = lab_scaffold.wire_reference.decode_frame

        def permissive(raw):
            data = load_config(raw.decode("utf-8-sig").rstrip("\n").encode("utf-8"))
            return {"kind": "request", "id": data["id"], "method": data["method"]}

        lab_scaffold.wire_reference.decode_frame = permissive
        try:
            regressed = lab_scaffold._wire_check()
        finally:
            lab_scaffold.wire_reference.decode_frame = original
        self.assertFalse(all(regressed["checks"].values()))
        self.assertNotEqual(regressed, lab_scaffold._wire_check())


class BundleTests(unittest.TestCase):
    def test_bundle_is_honest_and_reproducible(self):
        bundle = lab_scaffold.build_bundle()
        self.assertEqual(bundle, lab_scaffold.build_bundle())
        recomputed = dict(bundle)
        digest = recomputed.pop("sha256")
        self.assertEqual(digest, hashlib.sha256(canonical_bytes(recomputed)).hexdigest())
        self.assertEqual(bundle["scope"], "local_lab_scaffold")
        self.assertEqual(bundle["topology_sha256"],
                         topology_digest(TOPOLOGY_V1))
        self.assertTrue(all(item["status"] == "pass" for item in bundle["local_checks"]))
        for field in ("vm_execution_verified", "runtime_protection_validated",
                      "human_acceptance_verified", "certification_claim"):
            self.assertIs(bundle[field], False)

    def test_every_vm_scenario_is_explicitly_not_run(self):
        scenarios = lab_scaffold.build_bundle()["scenarios"]
        self.assertEqual([item["id"] for item in scenarios],
                         [f"L{i:02d}" for i in range(1, 13)])
        for item in scenarios:
            self.assertEqual(item["status"], "not_run")
            self.assertEqual(item["blocked_by"], "vm_execution")
            for key in ("started_utc", "ended_utc", "baseline_sha256",
                        "candidate_sha256", "witness_sha256"):
                self.assertIsNone(item[key])

    def test_bundle_carries_no_raw_synthetic_values(self):
        encoded = json.dumps(lab_scaffold.build_bundle(), sort_keys=True)
        for value in ("synthetic-secret", "example.invalid", "synthetic-command",
                      "synthetic-result"):
            self.assertNotIn(value, encoded)


class CLITests(unittest.TestCase):
    def test_cli_is_deterministic_and_silent_on_stderr(self):
        command = [sys.executable, str(ROOT / "lab" / "lab_scaffold.py")]
        first = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        second = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(first.returncode, 0)
        self.assertEqual(first.stderr, "")
        self.assertEqual(first.stdout, second.stdout)
        report = json.loads(first.stdout)
        self.assertEqual(report, lab_scaffold.build_bundle())


if __name__ == "__main__":
    unittest.main()
