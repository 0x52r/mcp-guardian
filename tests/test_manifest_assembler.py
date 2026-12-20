import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import MAX_BYTES
from lab.evidence_contract import summarize
from lab.manifest_assembler import assemble


COMMIT = "a" * 40
START = "2026-01-01T00:00:00Z"
END = "2026-01-01T00:00:01Z"


def assembly_spec(status="pass"):
    executed = status != "not_run"
    return {
        "schema_version": 1,
        "environment": {"hypervisor": "synthetic-hypervisor", "client_guest": "linux",
                        "candidate_guest": "linux", "snapshot": "clean-v1",
                        "isolation_artifact": "evidence/isolation.jsonl"},
        "scenarios": [{
            "id": f"L{i:02d}", "status": status,
            "started_utc": START if executed else None,
            "ended_utc": END if executed else None,
            "baseline_artifact": f"evidence/L{i:02d}/baseline.jsonl" if executed else None,
            "candidate_artifact": f"evidence/L{i:02d}/candidate.jsonl" if executed else None,
            "witness_artifact": f"evidence/L{i:02d}/witness.jsonl" if executed else None,
        } for i in range(1, 13)],
    }


class ManifestAssemblyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        # The environment record is required even when every scenario is not_run.
        self._artifact("evidence/isolation.jsonl")

    def _artifact(self, name, data=b"synthetic-evidence-record"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def _write_executed_artifacts(self):
        expected = {"isolation": self._artifact("evidence/isolation.jsonl")}
        for i in range(1, 13):
            for kind in ("baseline", "candidate", "witness"):
                expected[f"L{i:02d}-{kind}"] = self._artifact(
                    f"evidence/L{i:02d}/{kind}.jsonl")
        return expected

    def test_executed_manifest_is_accepted_by_the_contract(self):
        expected = self._write_executed_artifacts()
        manifest, summary = assemble(assembly_spec(), COMMIT, self.root)
        self.assertEqual(manifest["candidate"], COMMIT)
        self.assertEqual(manifest["environment"]["isolation_sha256"], expected["isolation"])
        for entry in manifest["scenarios"]:
            for kind in ("baseline", "candidate", "witness"):
                self.assertEqual(entry[f"{kind}_sha256"], expected[f"{entry['id']}-{kind}"])
        self.assertEqual(summary, summarize(manifest, COMMIT))
        self.assertEqual(summary["counts"], {"pass": 12, "fail": 0, "not_run": 0})
        self.assertTrue(summary["all_scenarios_reported_pass"])
        for field in ("artifact_contents_verified", "vm_execution_verified",
                      "human_acceptance_verified", "runtime_protection_validated"):
            self.assertIs(summary[field], False)
        self.assertNotIn("evidence/", json.dumps(manifest))

    def test_unexecuted_matrix_is_not_a_pass(self):
        manifest, summary = assemble(assembly_spec("not_run"), COMMIT, self.root)
        self.assertEqual(summary["counts"], {"pass": 0, "fail": 0, "not_run": 12})
        self.assertFalse(summary["all_scenarios_reported_pass"])
        for entry in manifest["scenarios"]:
            self.assertEqual(entry["status"], "not_run")
            for key in ("started_utc", "ended_utc", "baseline_sha256",
                        "candidate_sha256", "witness_sha256"):
                self.assertIsNone(entry[key])

    def test_rejects_ambiguous_spec_and_untrusted_commit(self):
        mutations = [
            lambda d: d.update(extra="synthetic"),
            lambda d: d.update(schema_version=True),
            lambda d: d["scenarios"].pop(),
            lambda d: d["scenarios"][0].update(id="L99"),
            lambda d: d["scenarios"][0].update(id="L02"),
            lambda d: d["scenarios"][0].update(id=[]),
            lambda d: d["scenarios"][0].update(status="unknown"),
            lambda d: d["environment"].update(snapshot="host/name"),
            lambda d: d["environment"].update(extra="synthetic"),
            lambda d: d["scenarios"][0].update(started_utc="2026/01/01T00:00:00Z"),
            lambda d: d["scenarios"][0].update(ended_utc="2025-01-01T00:00:00Z"),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                data = assembly_spec()
                mutate(data)
                assemble(data, COMMIT, self.root)
        data = assembly_spec("not_run")
        data["scenarios"][0]["witness_artifact"] = "evidence/witness.jsonl"
        with self.assertRaises(ValueError):
            assemble(data, COMMIT, self.root)
        with self.assertRaises(ValueError):
            assemble(assembly_spec("not_run"), "c" * 39, self.root)
        with self.assertRaises(ValueError):
            assemble(assembly_spec("not_run"), COMMIT, self.root / "missing")

    def test_rejects_unsafe_missing_and_oversized_artifacts(self):
        self._write_executed_artifacts()
        for bad in ("../outside.jsonl", "/etc/passwd", "a\\b.jsonl",
                    "evidence/../outside.jsonl", "x" * 129, "evidence/absent.jsonl"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                data = assembly_spec()
                data["environment"]["isolation_artifact"] = bad
                assemble(data, COMMIT, self.root)
        self._artifact("evidence/oversized.jsonl", b"x" * (MAX_BYTES + 1))
        data = assembly_spec()
        data["scenarios"][0]["witness_artifact"] = "evidence/oversized.jsonl"
        with self.assertRaises(ValueError):
            assemble(data, COMMIT, self.root)

    def test_cyclic_symlink_keeps_the_exit_two_contract(self):
        link = self.root / "evidence" / "loop.jsonl"
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable in this environment")
        data = assembly_spec()
        data["environment"]["isolation_artifact"] = "evidence/loop.jsonl"
        with self.assertRaises(ValueError):
            assemble(data, COMMIT, self.root)
        spec_path = self.root / "spec.json"
        spec_path.write_text(json.dumps(data), encoding="utf-8")
        command = [sys.executable, str(ROOT / "lab" / "manifest_assembler.py"),
                   str(spec_path), "--expected-commit", COMMIT,
                   "--artifacts-root", str(self.root)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn("error: invalid or unavailable evidence assembly inputs", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(str(self.root), result.stderr)

    def test_cli_roundtrip_with_validator(self):
        self._write_executed_artifacts()
        spec_path = self.root / "spec.json"
        spec_path.write_text(json.dumps(assembly_spec()), encoding="utf-8")
        command = [sys.executable, str(ROOT / "lab" / "manifest_assembler.py"),
                   str(spec_path), "--expected-commit", COMMIT,
                   "--artifacts-root", str(self.root)]
        first = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        second = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(first.returncode, 0)
        self.assertEqual(first.stderr, "")
        self.assertEqual(first.stdout, second.stdout)
        manifest = json.loads(first.stdout)
        self.assertEqual(manifest, assemble(assembly_spec(), COMMIT, self.root)[0])

        manifest_path = self.root / "manifest.json"
        manifest_path.write_text(first.stdout, encoding="utf-8")
        validator = [sys.executable, str(ROOT / "lab" / "evidence_contract.py"),
                     str(manifest_path), "--expected-commit", COMMIT]
        checked = subprocess.run(validator, cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(checked.returncode, 0)

        spec_path.write_text(json.dumps(assembly_spec("not_run")), encoding="utf-8")
        unexecuted = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(unexecuted.returncode, 3)


if __name__ == "__main__":
    unittest.main()
