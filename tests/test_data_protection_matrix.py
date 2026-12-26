import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "security" / "DATA_PROTECTION_MATRIX.md"
THREAT_MODEL = ROOT / "docs" / "security" / "THREAT_MODEL.md"

PATH_REFERENCE = re.compile(r"`([A-Za-z0-9_./-]+\.(?:md|py|rs|json|toml))`")


def threat_rows(text):
    rows = []
    for line in text.splitlines():
        if line.startswith("| ") and "---" not in line:
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if cells and cells[0] != "Threat":
                rows.append(cells[0])
    return rows


class DataProtectionMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = MATRIX.read_text(encoding="utf-8")
        cls.threats = threat_rows(THREAT_MODEL.read_text(encoding="utf-8"))

    def test_every_threat_model_row_is_mapped(self):
        self.assertEqual(len(self.threats), 9)
        for threat in self.threats:
            with self.subTest(threat=threat):
                self.assertIn(f"| {threat} |", self.matrix)

    def test_referenced_repository_files_exist(self):
        references = set(PATH_REFERENCE.findall(self.matrix))
        self.assertTrue(references)
        for reference in sorted(references):
            with self.subTest(reference=reference):
                self.assertTrue((ROOT / reference).is_file(), reference)

    def test_matrix_keeps_explicit_non_claims(self):
        lowered = " ".join(self.matrix.lower().split())
        for phrase in (
            "refs #14",
            "does not close #14",
            "not a real dlp",
            "no secret broker",
            "no os sandbox",
            "not a sandbox",
            "never grants authorization",
            "remains open",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, lowered)


if __name__ == "__main__":
    unittest.main()
