# Isolated VM laboratory execution playbook

Refs #18, DEC-011 option C. This playbook is for an **authorized human maintainer**. No agent provisions a VM, runs a guest, executes untrusted input or grants acceptance by running these steps. The tools `lab/manifest_assembler.py` and `lab/evidence_contract.py` only assemble and validate metadata; they do not execute or authenticate anything.

## Prerequisites and stop conditions

- Obtain explicit written authorization for the host and the VM allocation. Use only systems, files and artifacts you own or are authorized to inspect.
- Use disposable Linux VMs on an isolated host-only virtual network: no bridge, no NAT, no default route, no production credentials, no host directory mounts, no shared clipboard and no public endpoints. No real data, third-party targets or production services.
- Declare the baseline inline before testing: host-only network with bridge, NAT and default route disabled; guest A (synthetic client), guest B (candidate plus synthetic server) and guest C (witness); bounded CPU, memory and disk limits; and five isolation requirements (no shared folders, no clipboard, no production credentials, no public endpoints, clean snapshot per scenario). A declarative validator for this topology is proposed separately in #63 and is not required to execute this playbook. Record hypervisor and guest versions, resource limits and snapshot identifiers as sanitized labels only — no hostnames, personal data, paths or credentials.
- Freeze and record the exact approved candidate SHA (`git rev-parse HEAD`). The expected commit supplied to the tools must come from that approval, never from a manifest.
- **Stop immediately** if isolation cannot be established. Do not run external scans or exploitation. A negative or unavailable result is not evidence of safety.

## Scenario execution

VM A runs the synthetic client and scenarios from `lab/README.md`; VM B runs the candidate and the synthetic server; VM C (recommended) collects sanitized evidence through a separate read-only export. Restore clean snapshots between scenarios. For each of L01–L12:

1. Confirm the isolation record and snapshot identifiers before starting.
2. Run the baseline with the candidate absent, then the mediated run with identical fixtures. Record actual outcomes, not expected outcomes.
3. Observe fixture-side state independently on VM C; a policy decision or log alone is not proof that an action was blocked.
4. Capture sanitized records separately, with UTC timestamps in `YYYY-MM-DDTHH:MM:SSZ`, and retain the originals in authorized local storage. Review before any export.
5. If a prerequisite (for example runtime mediation, trusted approvals or platform sandbox) is unavailable, record `not_run` with null timestamps and digests. Never mark a missing prerequisite as `pass` and never manufacture placeholder digests.

Use only fixtures owned by this repository; do not execute arbitrary tool arguments or connect to live endpoints.

## Assembling and checking the manifest

Create an assembly spec (strict schema v1) containing the sanitized environment labels and relative artifact names beneath one artifacts root:

```json
{
  "schema_version": 1,
  "environment": {
    "hypervisor": "synthetic-hypervisor",
    "client_guest": "linux",
    "candidate_guest": "linux",
    "snapshot": "clean-v1",
    "isolation_artifact": "evidence/isolation.jsonl"
  },
  "scenarios": [
    {
      "id": "L01",
      "status": "pass",
      "started_utc": "2026-01-01T00:00:00Z",
      "ended_utc": "2026-01-01T00:00:01Z",
      "baseline_artifact": "evidence/L01/baseline.jsonl",
      "candidate_artifact": "evidence/L01/candidate.jsonl",
      "witness_artifact": "evidence/L01/witness.jsonl"
    }
  ]
}
```

The `scenarios` list must contain all twelve IDs exactly once. A `not_run` entry must use `null` for both timestamps and all three artifact names. Then run, from an authorized checkout:

```
python lab/manifest_assembler.py spec.json --expected-commit <approved-40-hex-SHA> --artifacts-root <directory> > manifest.json
python lab/evidence_contract.py manifest.json --expected-commit <approved-40-hex-SHA>
```

The assembler hashes only explicitly supplied files beneath the artifacts root (bounded reads, relative paths only, no path escapes) and rejects ambiguous or incomplete input. It emits the versioned manifest directly consumable by the validator. Exit codes match the validator: `0` means well-formed metadata reporting all scenarios passed, `3` means valid metadata with failed or unexecuted scenarios, `2` means invalid or unreadable input. Paths never appear in the manifest.

## Independent verification and human acceptance

Hashes provide integrity against a trusted reference, **not** proof of authenticity. Separately verify every artifact digest, the environment record, the observations, their provenance and the snapshot identity before acceptance. Review sanitized reports before sharing; server aliases and rule IDs may be sensitive.

Record the commands, results, limitations and the candidate SHA. An authorized maintainer must review the evidence and **explicitly approve that exact SHA**; a changed candidate needs new approval. No self-approval. Only after acceptance and integration may #18 be closed. This playbook establishes no certification, production readiness or runtime protection claim, and the offline checks in `lab/` never substitute for the VM run.
