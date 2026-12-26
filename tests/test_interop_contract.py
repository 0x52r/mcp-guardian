import json
import unittest
from pathlib import Path

from integrations.event_contract import (
    FIELDS,
    FINDINGS,
    ID,
    SOURCE_KINDS,
    summarize_fixture,
    validate_event,
)

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads(
    (ROOT / "tests" / "fixtures" / "interop-conformance-vectors-v1.json").read_text(
        encoding="utf-8"
    )
)


def event(source="mcp-guardian"):
    return {"schema_version": 1, "event_id": "a" * 32, "correlation_id": "b" * 32,
            "source": source, "kind": SOURCE_KINDS[source], "finding": "deny"}


class InteropTests(unittest.TestCase):
    def test_all_sources_are_unverified_observations(self):
        for source in SOURCE_KINDS:
            item = event(source)
            for finding in ("allow", "deny", "unknown", "degraded"):
                item["finding"] = finding
                result = summarize_fixture(item)
                self.assertEqual(result["observation"], item)
                self.assertFalse(result["source_authenticated"])
                self.assertFalse(result["authorization_granted"])
                self.assertIsNot(result["observation"], item)

    def test_reject_extra_fields_and_malformed_observations(self):
        for invalid in (dict(event(), payload="synthetic-secret"),
                        dict(event(), source=[]), dict(event(), source="noetra"),
                        dict(event(), finding=[]), dict(event(), finding="execute"),
                        dict(event(), schema_version=True), dict(event(), event_id="a" * 31),
                        dict(event(), correlation_id="synthetic-secret"), {}):
            with self.assertRaisesRegex(ValueError, "^invalid interoperability observation$"):
                validate_event(invalid)

    def test_schema_field_contract(self):
        schema = json.loads((ROOT / "schemas" / "interop-event-v1.json").read_text(encoding="utf-8"))
        self.assertEqual(set(schema["required"]), set(event()))
        self.assertEqual(set(schema["properties"]["source"]["enum"]), set(SOURCE_KINDS))
        self.assertFalse(schema["additionalProperties"])

    def test_conformance_vectors(self):
        names = [vector["name"] for vector in VECTORS["valid"] + VECTORS["invalid"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(
            {vector["event"]["source"] for vector in VECTORS["valid"]}, set(SOURCE_KINDS)
        )
        self.assertEqual(
            {vector["event"]["finding"] for vector in VECTORS["valid"]}, set(FINDINGS)
        )
        for vector in VECTORS["valid"]:
            with self.subTest(vector=vector["name"]):
                self.assertEqual(validate_event(vector["event"]), vector["event"])
                result = summarize_fixture(vector["event"])
                self.assertFalse(result["source_authenticated"])
                self.assertFalse(result["authorization_granted"])
        for vector in VECTORS["invalid"]:
            with self.subTest(vector=vector["name"]):
                with self.assertRaisesRegex(
                    ValueError, "^invalid interoperability observation$"
                ):
                    validate_event(vector["event"])

    def test_schema_validator_parity(self):
        schema = json.loads((ROOT / "schemas" / "interop-event-v1.json").read_text(encoding="utf-8"))
        properties = schema["properties"]
        self.assertEqual(set(schema["required"]), FIELDS)
        self.assertEqual(set(properties), FIELDS)
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(properties["source"]["enum"]), set(SOURCE_KINDS))
        self.assertEqual(set(properties["kind"]["enum"]), set(SOURCE_KINDS.values()))
        self.assertEqual(set(properties["finding"]["enum"]), set(FINDINGS))
        self.assertEqual(properties["schema_version"], {"type": "integer", "const": 1})
        for field in ("event_id", "correlation_id"):
            self.assertEqual(properties[field]["type"], "string")
            self.assertEqual(properties[field]["pattern"], f"^{ID.pattern}$")

    def test_source_kind_mismatch_is_a_validator_only_rejection(self):
        # The JSON schema enums alone accept every source/kind combination;
        # only the runtime validator binds a kind to its source. Lock that
        # gap in so schema-only consumers are not mistaken for conformance.
        schema = json.loads((ROOT / "schemas" / "interop-event-v1.json").read_text(encoding="utf-8"))
        mismatches = [
            vector
            for vector in VECTORS["invalid"]
            if vector["name"].startswith("source/kind mismatch")
        ]
        self.assertEqual(len(mismatches), len(SOURCE_KINDS))
        for vector in mismatches:
            with self.subTest(vector=vector["name"]):
                item = vector["event"]
                self.assertIn(item["source"], schema["properties"]["source"]["enum"])
                self.assertIn(item["kind"], schema["properties"]["kind"]["enum"])
                with self.assertRaisesRegex(
                    ValueError, "^invalid interoperability observation$"
                ):
                    validate_event(item)
