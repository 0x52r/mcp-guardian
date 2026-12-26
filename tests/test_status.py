import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian_status import (render, render_json, render_review, summarize,
                               summarize_changes, summarize_policy)

ROOT = Path(__file__).resolve().parent.parent


class StatusTests(unittest.TestCase):
    def setUp(self):
        self.before = {"schema_version": 1, "servers": [
            {"name": "removed-secret", "transport": "unknown"},
            {"name": "changed-secret", "transport": "stdio"},
        ]}
        self.after = {"schema_version": 1, "servers": [
            {"name": "changed-secret", "transport": "remote"},
            {"name": "added-secret", "transport": "unknown"},
            {"name": "\x1b[31m", "transport": "stdio"},
        ]}
        self.policy = {"schema_version": 1, "rules": [
            {"id": "rule-secret", "effect": "allow", "match": {"transport": "remote"}},
            {"id": "deny-secret", "effect": "deny", "match": {"name": "\x1b[31m"}},
        ]}

    def test_review_counts_reuse_offline_engines(self):
        changes = summarize_changes(self.before, self.after)
        self.assertEqual(changes, {"added": 2, "removed": 1, "changed": 1,
                                   "unknown_before": 1, "unknown_after": 1})
        policy = summarize_policy(self.after, self.policy)
        self.assertEqual(policy, {"allow": 1, "deny": 1, "unknown": 1})
        for language in ("en", "pt-BR"):
            view = render_review(changes, policy, language)
            self.assertNotIn("secret", view)
            self.assertNotIn("\x1b", view)
        self.assertIn("not authorization", render_review(changes, policy, "en"))
        self.assertIn("não são autorizações", render_review(changes, policy, "pt-BR"))

    def test_empty_and_unchanged_review(self):
        empty = {"schema_version": 1, "servers": []}
        self.assertTrue(all(value == 0 for value in summarize_changes(empty, empty).values()))
        self.assertTrue(all(value == 0 for value in summarize_policy(empty, self.policy).values()))
        self.assertEqual(render_review(None, None, "en"), "")
        same = summarize_changes(self.after, self.after)
        self.assertEqual((same["added"], same["removed"], same["changed"]), (0, 0, 0))

    def test_review_cli_requires_stable_aliases_and_sanitizes_input(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / (name + ".json") for name in ("baseline", "current", "policy")]
            originals = [json.dumps(data) for data in (self.before, self.after, self.policy)]
            for path, raw in zip(paths, originals):
                path.write_text(raw, encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian_status", str(paths[1])]
            opts = ["--baseline", str(paths[0]), "--policy", str(paths[2])]
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            def invoke(args):
                return subprocess.run(cmd + args, cwd=ROOT, capture_output=True,
                                      encoding="utf-8", env=env, timeout=5)
            for option in (opts[:2], opts[2:], opts):
                denied = invoke(option)
                self.assertEqual((denied.returncode, denied.stdout), (2, ""))
            for language, labels in (
                ("en", ("Added: 2", "Deny findings: 1", "Unknown findings: 1",
                        "Active protection: not assessed")),
                ("pt-BR", ("Adicionados: 2", "Negações indicadas: 1", "Resultados desconhecidos: 1",
                           "Proteção ativa: não avaliada")),
            ):
                result = invoke(opts + ["--stable-aliases", "--language", language])
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                for label in labels:
                    self.assertIn(label, result.stdout)
                self.assertNotIn("secret", result.stdout)
                self.assertNotIn("\x1b", result.stdout)
            self.assertEqual([p.read_text(encoding="utf-8") for p in paths], originals)
            paths[2].write_text('{"synthetic-secret": true}', encoding="utf-8")
            invalid = invoke(opts + ["--stable-aliases"])
            self.assertEqual((invalid.returncode, invalid.stdout), (2, ""))
            self.assertNotIn("synthetic-secret", invalid.stderr)

    def test_counts_and_bilingual_static_output(self):
        data = {"schema_version": 1, "servers": [
            {"name": "synthetic-secret", "transport": "stdio"},
            {"name": "\x1b[31m", "transport": "remote"},
            {"name": "uncertain", "transport": "unknown"}]}
        counts = summarize(data)
        self.assertEqual(counts, {"stdio": 1, "remote": 1, "unknown": 1})
        for language in ("en", "pt-BR"):
            result = render(counts, language)
            self.assertNotIn("synthetic-secret", result)
            self.assertNotIn("\x1b", result)
        self.assertIn("Active protection: not assessed", render(counts))
        self.assertIn("Proteção ativa: não avaliada", render(counts, "pt-BR"))

    def test_invalid_snapshot(self):
        with self.assertRaises(ValueError):
            summarize({"schema_version": 2, "servers": []})

    def test_cli_read_only_and_sanitized_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            raw = json.dumps({"schema_version": 1, "servers": []})
            path.write_text(raw, encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian_status", str(path)]
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            result = subprocess.run(cmd + ["--language", "pt-BR"], cwd=ROOT,
                                    capture_output=True, encoding="utf-8", env=env, timeout=5)
            self.assertEqual(result.returncode, 0)
            self.assertIn("Servidores: 0", result.stdout)
            self.assertEqual(path.read_text(encoding="utf-8"), raw)
            path.write_text('{"synthetic-secret":true}', encoding="utf-8")
            result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("synthetic-secret", result.stderr)


    def test_json_aggregates_only(self):
        counts = summarize(self.after)
        changes = summarize_changes(self.before, self.after)
        policy = summarize_policy(self.after, self.policy)
        raw = render_json(counts, changes, policy)
        self.assertNotIn("secret", raw)
        self.assertNotIn("\x1b", raw)
        report = json.loads(raw)
        self.assertEqual(report["inventory"],
                         {"total": 3, "stdio": 1, "remote": 1, "unknown": 1})
        self.assertEqual(report["changes"], changes)
        self.assertEqual(report["policy_findings"],
                         {**policy, "authorization": False})
        self.assertEqual(report["active_protection"], "not_assessed")
        bare = json.loads(render_json(counts))
        self.assertNotIn("changes", bare)
        self.assertNotIn("policy_findings", bare)

    def test_json_cli_and_sanitized_error(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / (name + ".json")
                     for name in ("baseline", "current", "policy")]
            for path, data in zip(paths, (self.before, self.after, self.policy)):
                path.write_text(json.dumps(data), encoding="utf-8")
            cmd = [sys.executable, "-m", "mcp_guardian_status", str(paths[1]), "--json"]
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            def invoke(args):
                return subprocess.run(cmd + args, cwd=ROOT, capture_output=True,
                                      encoding="utf-8", env=env, timeout=5)
            result = invoke(["--baseline", str(paths[0]), "--policy", str(paths[2]),
                             "--stable-aliases"])
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            self.assertNotIn("secret", result.stdout)
            self.assertNotIn("\x1b", result.stdout)
            self.assertEqual(json.loads(result.stdout)["inventory"]["total"], 3)
            denied = invoke(["--baseline", str(paths[0])])
            self.assertEqual((denied.returncode, denied.stdout), (2, ""))
            paths[1].write_text('{"synthetic-secret": true}', encoding="utf-8")
            invalid = invoke([])
            self.assertEqual((invalid.returncode, invalid.stdout), (2, ""))
            self.assertNotIn("synthetic-secret", invalid.stderr)
