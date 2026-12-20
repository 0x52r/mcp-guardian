"""Sanitized, declarative lab topology contract. No VM provisioning or I/O."""
import hashlib
import json
import re

SCHEMA_VERSION = 1
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
NETWORK_FIELDS = frozenset(("mode", "bridge", "nat", "default_route"))
GUEST_FIELDS = frozenset(("label", "vcpu", "memory_mb", "disk_mb"))
GUESTS = frozenset(("client", "candidate", "witness"))
ISOLATION = frozenset((
    "no_shared_folders", "no_clipboard", "no_production_credentials",
    "no_public_endpoints", "clean_snapshot_per_scenario"))
BOUNDS = {"vcpu": (1, 8), "memory_mb": (512, 8192), "disk_mb": (1024, 65536)}

TOPOLOGY_V1 = {
    "schema_version": 1,
    "topology_id": "synthetic-hostonly-v1",
    "network": {"mode": "host_only", "bridge": False, "nat": False,
                "default_route": False},
    "guests": {
        "client": {"label": "vm-a-client", "vcpu": 1, "memory_mb": 1024, "disk_mb": 8192},
        "candidate": {"label": "vm-b-candidate", "vcpu": 2, "memory_mb": 2048, "disk_mb": 16384},
        "witness": {"label": "vm-c-witness", "vcpu": 1, "memory_mb": 1024, "disk_mb": 8192},
    },
    "isolation": ["no_shared_folders", "no_clipboard", "no_production_credentials",
                  "no_public_endpoints", "clean_snapshot_per_scenario"],
}


def canonical_bytes(data):
    """One canonical encoding shared by every lab digest in this scaffold."""
    return json.dumps(data, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":")).encode("utf-8")


def _label(value):
    return isinstance(value, str) and LABEL.fullmatch(value) is not None


def _bounded_int(value, low, high):
    return type(value) is int and low <= value <= high


def validate_topology(data):
    """Return a normalized copy, or raise ValueError for ambiguous topology."""
    if (not isinstance(data, dict)
            or set(data) != {"schema_version", "topology_id", "network", "guests", "isolation"}
            or type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION
            or not _label(data["topology_id"])):
        raise ValueError("invalid lab topology")

    network = data["network"]
    if (not isinstance(network, dict) or set(network) != NETWORK_FIELDS
            or network["mode"] != "host_only"
            or any(network[key] is not False
                   for key in ("bridge", "nat", "default_route"))):
        raise ValueError("invalid lab network topology")

    guests = data["guests"]
    if not isinstance(guests, dict) or set(guests) != GUESTS:
        raise ValueError("invalid lab guest topology")
    for guest in guests.values():
        if (not isinstance(guest, dict) or set(guest) != GUEST_FIELDS
                or not _label(guest["label"])
                or any(not _bounded_int(guest[key], *BOUNDS[key]) for key in BOUNDS)):
            raise ValueError("invalid lab guest topology")

    isolation = data["isolation"]
    if (not isinstance(isolation, list) or len(isolation) != len(ISOLATION)
            or any(not isinstance(item, str) for item in isolation)
            or set(isolation) != ISOLATION):
        raise ValueError("invalid lab isolation requirements")

    return json.loads(canonical_bytes(data))


def topology_digest(data):
    """SHA-256 of the validated canonical topology record, not a VM check."""
    return hashlib.sha256(canonical_bytes(validate_topology(data))).hexdigest()
