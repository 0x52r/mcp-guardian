"""Assemble a versioned VM evidence manifest from explicitly supplied artifacts."""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_guardian import MAX_BYTES, SafeArgumentParser, load_config
from lab.evidence_contract import COMMIT, LABEL, SCENARIOS, UTC, summarize

ENV_FIELDS = ("hypervisor", "client_guest", "candidate_guest", "snapshot",
              "isolation_artifact")
SCENARIO_FIELDS = ("id", "status", "started_utc", "ended_utc",
                   "baseline_artifact", "candidate_artifact", "witness_artifact")
TIME_FIELDS = ("started_utc", "ended_utc")
PATH_FIELDS = ("baseline_artifact", "candidate_artifact", "witness_artifact")
RELATIVE_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,127}")


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _fields(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("invalid evidence assembly fields")


def _relative_path(value):
    if (not _matches(RELATIVE_PATH, value) or Path(value).is_absolute()
            or any(part in ("", ".", "..") for part in value.split("/"))):
        raise ValueError("invalid artifact path")
    return Path(value)


def _resolved(path):
    # Cyclic symlinks raise RuntimeError on Python 3.11/3.12; keep the exit-2 contract.
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        raise ValueError("artifact not available") from None


def _digest(root, value):
    path = _resolved(root / _relative_path(value))
    base = _resolved(root)
    if not path.is_relative_to(base) or not path.is_file():
        raise ValueError("artifact not available")
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except OSError:
        raise ValueError("artifact not available") from None
    if len(raw) > MAX_BYTES:
        raise ValueError("artifact too large")
    return hashlib.sha256(raw).hexdigest()


def _environment(env, root):
    _fields(env, ENV_FIELDS)
    if not all(_matches(LABEL, env[key]) for key in ENV_FIELDS[:-1]):
        raise ValueError("invalid environment labels")
    return {
        "hypervisor": env["hypervisor"],
        "client_guest": env["client_guest"],
        "candidate_guest": env["candidate_guest"],
        "snapshot": env["snapshot"],
        "isolation_sha256": _digest(root, env["isolation_artifact"]),
    }


def _scenario(entry, root):
    _fields(entry, SCENARIO_FIELDS)
    sid, status = entry["id"], entry["status"]
    if (not isinstance(sid, str) or sid not in SCENARIOS
            or not isinstance(status, str) or status not in ("pass", "fail", "not_run")):
        raise ValueError("invalid scenario or status")
    if status == "not_run":
        if any(entry[key] is not None for key in TIME_FIELDS + PATH_FIELDS):
            raise ValueError("unexecuted scenario contains evidence")
        return {"id": sid, "status": "not_run", "started_utc": None, "ended_utc": None,
                "baseline_sha256": None, "candidate_sha256": None, "witness_sha256": None}
    if (any(not _matches(UTC, entry[key]) for key in TIME_FIELDS)
            or entry["started_utc"] > entry["ended_utc"]):
        raise ValueError("invalid scenario timestamps")
    digests = {key: _digest(root, entry[key]) for key in PATH_FIELDS}
    return {"id": sid, "status": status,
            "started_utc": entry["started_utc"], "ended_utc": entry["ended_utc"],
            "baseline_sha256": digests["baseline_artifact"],
            "candidate_sha256": digests["candidate_artifact"],
            "witness_sha256": digests["witness_artifact"]}


def assemble(spec, expected_commit, root):
    """Return (manifest, contract summary); never invent a digest or a VM result."""
    if not _matches(COMMIT, expected_commit):
        raise ValueError("invalid expected commit")
    _fields(spec, ("schema_version", "environment", "scenarios"))
    if type(spec["schema_version"]) is not int or spec["schema_version"] != 1:
        raise ValueError("invalid assembly version")
    root = Path(root)
    if not root.is_dir():
        raise ValueError("invalid artifacts root")

    manifest = {"schema_version": 1, "candidate": expected_commit,
                "environment": _environment(spec["environment"], root),
                "scenarios": []}
    entries = spec["scenarios"]
    if not isinstance(entries, list) or len(entries) != len(SCENARIOS):
        raise ValueError("expected complete scenario matrix")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid scenario entry")
        item = _scenario(entry, root)
        if item["id"] in seen:
            raise ValueError("duplicate scenario")
        seen.add(item["id"])
        manifest["scenarios"].append(item)
    if seen != SCENARIOS:
        raise ValueError("expected complete scenario matrix")
    return manifest, summarize(manifest, expected_commit)


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--artifacts-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.spec.open("rb") as stream:
            spec = load_config(stream.read(MAX_BYTES + 1))
        manifest, summary = assemble(spec, args.expected_commit, args.artifacts_root)
    except (OSError, ValueError, UnicodeError, RuntimeError):
        parser.exit(2, "error: invalid or unavailable evidence assembly inputs\n")
    print(json.dumps(manifest, sort_keys=True, ensure_ascii=True))
    return 0 if summary["all_scenarios_reported_pass"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
