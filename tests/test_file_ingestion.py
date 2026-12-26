import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mcp_guardian import MAX_BYTES, read_bounded_file

ROOT = Path(__file__).resolve().parent.parent


class BoundedFileTests(unittest.TestCase):
    def test_reads_regular_file_with_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_bytes(b"x" * (MAX_BYTES + 10))
            self.assertEqual(len(read_bounded_file(path)), MAX_BYTES + 1)

    def test_rejects_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises((OSError, ValueError)):
                read_bounded_file(Path(directory))

    def test_symlink_to_regular_file_is_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "config.json"
            target.write_bytes(b"{}")
            link = Path(directory) / "link.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            self.assertEqual(read_bounded_file(link), b"{}")

    def test_character_device_is_rejected(self):
        device = Path("/dev/null")
        try:
            mode = device.stat().st_mode
        except OSError:
            self.skipTest("no /dev/null on this platform")
        if not stat.S_ISCHR(mode):
            self.skipTest("/dev/null is not a character device here")
        with self.assertRaises(ValueError):
            read_bounded_file(device)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs unavailable")
    def test_fifo_is_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "config.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                read_bounded_file(fifo)
            # The CLI must fail closed with the sanitized diagnostic instead
            # of blocking while opening the FIFO.
            result = subprocess.run(
                [sys.executable, "-m", "mcp_guardian", str(fifo)],
                cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr,
                             "error: unreadable or invalid configuration\n")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs unavailable")
    def test_review_cli_rejects_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "snapshot.fifo"
            os.mkfifo(fifo)
            result = subprocess.run(
                [sys.executable, "-m", "mcp_guardian_review", "diff",
                 str(fifo), str(fifo), "--stable-aliases"],
                cwd=ROOT, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr,
                             "error: invalid or unsupported review input\n")


if __name__ == "__main__":
    unittest.main()
