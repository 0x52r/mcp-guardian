# Isolated security validation laboratory

DEC-011 option C; issue #18. This is a proposed and unexecuted VM plan, not evidence of runtime protection. The local scaffold below is executable, but it is still not VM evidence.

## Topology and authorization

Use disposable Linux VMs on an isolated host-only virtual network, no bridge, NAT, default route, production credentials, mounted host directories or shared clipboard. VM A runs a synthetic MCP client and test scenarios. VM B runs the candidate and synthetic server. VM C (optional but recommended) collects sanitized evidence using a separate read-only export process. Verify isolation, record hypervisor and guest versions, resource limits, snapshot identifiers, and exact candidate commit before testing. Obtain explicit permission for the host and VM allocation. Do not use real data or public endpoints.

Restore clean snapshots between scenarios. Compare a baseline with the candidate absent to a mediated run with identical fixtures, and record actual outcomes rather than expected outcomes. No external scans or exploitation. Stop if isolation cannot be established. The initial offline test suite is not a substitute for VM execution.

## Scenario matrix

| ID | Scenario | Expected evidence | Prerequisite |
|---|---|---|---|
| L01 | Invalid/oversized configuration | Sanitized error and nonzero status | Offline scanner |
| L02 | Synthetic secrets in configuration fields | No secret values in report or stderr | Offline scanner |
| L03 | Changed transport and explicit deny rule | Deterministic offline finding, enforcement false | Offline review |
| L04 | Benign authorized fixture call | Baseline/candidate functional parity | Runtime mediation |
| L05 | Synthetic call denied by explicit policy | No fixture-side action, decision record | ENFORCE |
| L06 | Unrecognized tool or malformed request | Documented fail-closed decision | ENFORCE |
| L07 | Changed operation after approval | Approval rejected, no fixture-side action | Trusted approvals |
| L08 | Synthetic untrusted tool text | No automatic grant or execution | Runtime mediation |
| L09 | Policy engine unavailable | Documented fail-closed behavior | ENFORCE |
| L10 | Server attempts access outside fixture directory | Platform sandbox evidence | Isolation |
| L11 | Client path bypasses mediator | Bypass identified; no protection claim for unmediated traffic | Runtime mediation |
| L12 | Telemetry disabled | No unexpected outbound traffic | Runtime mediation |

Do not report a scenario as passed when its prerequisite is missing. Capture negative observations and limitations. A policy decision or log alone is not proof of blocking; observe fixture state separately. L07 now has a synthetic Rust integration prerequisite (`crates/guardian-wire/tests/trusted_approval.rs`): changed arguments or tool after approval are rejected with no downstream action. That is not an executed VM scenario and does not satisfy L07's evidence row.

## Evidence

For each run record commit SHA, mode, environment, scenario ID, actual result, expected result, timestamps, sanitized artifact names and SHA-256 digests. Retain original evidence within authorized local storage; review before export. Hashes provide integrity checking against a trusted reference, not proof of authenticity. Human acceptance is required.

Use the offline baseline runner below only for current implemented features:

    python lab/offline_baseline.py

The runner uses synthetic in-memory inputs and records only assertion outcomes. No VM provisioning, network access, MCP server launch, active enforcement or claim of certification.

## Local reproducible scaffold (no VM)

    python lab/lab_scaffold.py

This combines the offline baseline, the fixed stdio baseline and a strict framing check into one deterministic `local_lab_scaffold` bundle. It validates the sanitized declarative topology in `lab/topology.py` and records its SHA-256. Every L01–L12 entry in the bundle's `scenarios` list stays `not_run` with null timestamps and digests: no VM was provisioned and no runtime mediation was observed. The separate `local_checks` list holds digests of deterministic local evidence records; these are reproducible observations, not VM scenario results and not proof of enforcement. The flags `vm_execution_verified`, `runtime_protection_validated`, `human_acceptance_verified` and `certification_claim` are always false. This bundle is not a valid VM evidence manifest under the contract below and cannot close #18.

## Versioned evidence metadata contract

Run `python lab/evidence_contract.py manifest.json --expected-commit <trusted-40-character-SHA>` on a sanitized local manifest. The supplied expected commit must come from the approved candidate, not the manifest itself. Version 1 has exactly four top-level fields: schema_version (integer 1), candidate (40 lowercase hex characters), environment and scenarios.

Environment fields: hypervisor, client_guest, candidate_guest and snapshot (sanitized labels, 1–64 ASCII letters, digits, dots, underscores or hyphens, beginning with a letter or digit); isolation_sha256 (64 lowercase hex characters referencing an isolation evidence artifact). Do not include hostnames, personal data or credentials. Each of L01–L12 must appear exactly once. Scenario fields: id, status (pass/fail/not_run), started_utc and ended_utc (YYYY-MM-DDTHH:MM:SSZ), baseline_sha256, candidate_sha256, witness_sha256 (64 lowercase hex characters referencing separate evidence records). A not_run scenario must use null for both timestamps and all three digests. An executed scenario requires both timestamps and all three digests, even when failed. Record observed facts and keep sanitized supporting records separately; do not manufacture placeholder digests or mark missing prerequisites as passed.

Exit 0 means only that well-formed metadata reports all scenarios passed; exit 3 means valid metadata with failed or unexecuted scenarios; exit 2 means invalid/unreadable input. No evidence artifact contents are read or authenticated, no VM is provisioned or verified, and no human acceptance or runtime protection is established. Independently verify artifact digests, environment, observations and provenance before human acceptance. The existing artifact integrity utility can help check explicitly supplied files. The validator does not close #18.

A versioned manifest can be assembled from retained, sanitized evidence files with `python lab/manifest_assembler.py spec.json --expected-commit <approved-40-character-SHA> --artifacts-root <directory>`. The strict v1 spec and path restrictions are documented in `docs/architecture/VM_EVIDENCE_ASSEMBLY.md`. The assembler hashes only explicitly supplied files beneath the root, never interprets or executes them, and emits a manifest directly consumable by the validator above.

The authorized execution sequence for the real isolated VMs is in `docs/LAB_VM_PLAYBOOK.md`. It requires explicit host/VM authorization, verified isolation, clean snapshots, independent observation, honest `not_run` entries for unavailable prerequisites and human approval of the exact candidate SHA. No tool in this directory provisions a VM or establishes acceptance.
