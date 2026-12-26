# Data-protection threat-to-control matrix

Refs #14 (partial), DEC-005/008, ADR-004. This document maps every threat
row in `docs/security/THREAT_MODEL.md` to what exists in this repository
today, the verifiable evidence for it, and the gap that remains. It adds no
control, cryptography, sandbox, broker or runtime behavior, and it does not
close #14.

## How to read this matrix

- **State** uses a deliberately small vocabulary. `Fixture only` means a
  synthetic in-process model with synthetic data; `Offline only` means a
  local report over explicitly supplied files; `Adjacent partial` means
  evidence owned by another issue (named in the row) that must not be
  re-claimed for #14; `Absent` means design text only.
- **Evidence** names files a reviewer can open. A cited test proves only the
  synthetic behavior its fixture exercises; it is not proof of runtime
  blocking, isolation or protection against a real server.
- **Gap / pending decision** is the honest remainder: either missing
  implementation, missing validation (including the unexecuted VM lab in
  #18), or a choice only the maintainer can make.
- Fail-closed fixture behavior (unknown, invalid or unavailable evidence is
  denied or blocked in active fixture modes) is not a production guarantee.
  Observe and simulate modes remain descriptive. Unmediated paths,
  server-internal actions, a compromised host or kernel, and same-UID
  processes are outside every control cited below.

## Matrix

| Threat (from the threat model) | State | Existing control, fixture or document | Verifiable evidence | Gap / pending maintainer decision |
| --- | --- | --- | --- | --- |
| Confused deputy / privilege escalation | Fixture only, adjacent #12/#13 | Operation-bound approval fixture: exact binding of principal, session, server, tool, request ID, canonical parameter bytes, destination and policy revision; single-use consumption before forwarding; deny precedence; approval only through a separate surface, never a wire frame. Linux peer admission checks kernel peer credentials against a trusted expected UID. | `docs/architecture/TRUSTED_APPROVAL_AUTHORITY.md`, `crates/guardian-core/src/trusted_approval.rs`, `crates/guardian-wire/tests/trusted_approval.rs`, `docs/architecture/LINUX_PEER_ADMISSION.md`, `crates/guardian-wire/src/local_peer.rs` | No authenticated session, human approver, IPC/UI surface or runtime gateway exists; identities are synthetic and caller-configured, and same-UID processes are not separated. The threat model's validation (distinct fixture users and sessions) is not demonstrated with distinct OS users. Decision: the identity and session model a real mediator will trust. |
| Tool changes / misleading annotations | Offline only, plus fixture relay | Offline capability-manifest comparator over unverified declarations (free text, descriptions and prompts are rejected at ingestion, not evaluated); inventory diff reports added, removed and transport-changed aliases; the fixture relay derives the tool name from the decoded frame and a changed tool name produces no downstream write. | `docs/adr/0002-offline-capability-manifests.md`, `mcp_guardian_manifest.py`, `tests/test_manifest.py`, `docs/OFFLINE_REVIEW.md`, `docs/architecture/FIXTURE_POLICY_RELAY.md` | No versioned tool identity, trusted baseline, definition digest or signature exists, and a changed tool definition does not invalidate a prior authorization (approvals bind the tool name and parameters, not the definition). No live tool-list capture is compared. Decision: the canonical definition identity and who anchors the trusted baseline. |
| Prompt injection | Design plus ingestion boundary only | ADR-004: no LLM decides permission; deterministic policy only. Manifest ingestion rejects free-text descriptions and prompts instead of interpreting them. Approval cannot be supplied by a wire frame, so untrusted text cannot create the approval binding. | `docs/adr/0004-security-control-boundaries.md`, `docs/adr/0002-offline-capability-manifests.md`, `docs/architecture/TRUSTED_APPROVAL_AUTHORITY.md`, `lab/README.md` | No synthetic-instruction corpus proves that injected text never grants permission in a running mediator; lab scenario L08 is unexecuted. No classifier exists, and ADR-004 keeps any future classifier advisory only. Decision: whether an advisory classifier is ever in scope, after authenticated mediation. |
| Secret exposure / egress | Fixture only | Synthetic data boundary: exact destination-label allowlist and exact synthetic-canary byte matching over a bounded payload; active modes block unknown destinations and canary matches; a clear result only continues evaluation and never grants authorization; no payload or canary value is returned. The offline scanner emits only aliases and normalized transport, never command, arguments, environment values, headers or endpoint URLs, and can pseudonymize aliases. | `docs/security/FIXTURE_DATA_BOUNDARY.md`, `crates/guardian-core/src/fixture_data.rs`, `docs/FORMATS_PRIVACY.md`, `tests/test_formats_privacy.py` | This is not a real DLP system: encoded, transformed, split, compressed or encrypted secrets are undetectable, a destination label is not an authenticated endpoint or proof of actual egress, and there is no secret broker and no OS credential-store integration. Absence of secrets in runtime logs is unverified because no runtime log sink exists. Decision: destination binding and the broker model, without ever supplying real secrets to fixtures. |
| Filesystem and network access | Absent | Design text only: Linux first, evaluate Landlock, namespaces, seccomp and resource limits, fail closed in isolate/enforce modes when required controls are unavailable, and never claim equivalent isolation on Windows or macOS. The private-listener fixture restricts its own socket directory and socket permissions, which is not a server sandbox. | `docs/security/THREAT_MODEL.md`, `docs/architecture/LINUX_PRIVATE_LISTENER.md`, `lab/README.md` | No OS sandbox of any kind is implemented: no filesystem or network confinement of a server process, no capability probe, no unsupported-platform behavior in a runtime, and lab scenario L10 is unexecuted. A protocol proxy alone is not a sandbox. Decision: mechanism order on Linux and the exact fail-closed behavior when a mechanism is unavailable. |
| Supply chain | Adjacent partial, owned by #17 | Deterministic SHA-256/size artifact manifests over explicit local files, a locked Rust source inventory in CycloneDX structure, and an offline update-metadata preflight with sequence and expiry checks. These are cited so the row is not read as empty; they are #17 evidence and are not re-claimed for #14. | `docs/security/ARTIFACT_INTEGRITY.md`, `docs/security/CARGO_SOURCE_SBOM.md`, `docs/security/OFFLINE_UPDATE_PREFLIGHT.md`, `tests/test_artifact_integrity.py`, `tests/test_cargo_sbom.py`, `tests/test_update_preflight.py` | No signature or provenance verification, trusted keys, complete release SBOM, CVE correlation or advisory freshness exists; the threat model's invalid-signature and stale-advisory fixtures cannot be written until verification exists, and unknown must stay unknown. Decision: the ownership boundary between #14 and #17, and any advisory source with opt-in, no-upload rules. |
| Resource exhaustion | Fixture and offline partial | Bounded inputs throughout: 64 KiB frames, JSON depth and size limits, bounded pending requests, session request budgets, rule and ticket caps, a 256-entry audit witness whose exhaustion closes the session, data-boundary destination/canary/payload bounds, regular-file-only CLI inputs so special files cannot block a command, and per-operation peer timeouts with an opt-in session I/O budget. | `crates/guardian-core/src/mediation.rs`, `crates/guardian-core/src/protocol.rs`, `crates/guardian-wire/src/session/gate/audit.rs`, `crates/guardian-core/src/fixture_data.rs`, `docs/OFFLINE_REVIEW.md`, `docs/architecture/LINUX_PEER_ADMISSION.md` | No runtime quotas, concurrency or connection-rate limits, CPU or memory limits for a server process, or load evidence exist; the listener explicitly does not guarantee connection-rate or concurrency limits, and end-to-end slow-traffic deadlines are opt-in only. Decision: per-mode resource budgets and which exhaustion closes a session versus denies one operation. |
| Audit tampering | Fixture only | Bounded synthetic audit witness: fixed enums only (local sequence, mode, direction, outcome or sanitized error), no payload, request identifier, server/tool label, credentials, paths or response content; capacity is checked before forwarding and exhaustion closes the session with a separate flag and no silent downgrade or retry. | `docs/architecture/FIXTURE_AUDIT.md`, `crates/guardian-wire/src/session/gate/audit.rs` | The record is in-memory, single-instance, not persistent, not authenticated and not complete across a crash, so tampering is undetectable and there is no restricted writer, retention rule, trusted clock or authenticated checkpoint. The unauthenticated fixture gate can still be instantiated outside the audited wrapper. Decision: durable minimal event schema, protected storage and the checkpoint trust anchor; no audit cryptography is introduced here. |
| Policy tampering / outage | Fixture only | Strict fixture policy loader: unknown fields and unsupported effects reject the whole document, no wildcards, coercion, interpolation or fallback; a valid empty policy yields unknown, blocked in active fixture modes; deny takes precedence; approvals bind the policy revision and revocation by revision, session or lockdown prevents forwarding; invalid policy produces no downstream write. | `docs/architecture/RUST_FIXTURE_POLICY.md`, `crates/guardian-wire/src/policy.rs`, `docs/architecture/FIXTURE_POLICY_RELAY.md`, `docs/architecture/TRUSTED_APPROVAL_AUTHORITY.md` | The revision is a caller-provided label, not an authenticated version or digest; there is no protected policy loading (provenance, ownership, permissions, signature), atomic reload, rollback protection, or defined runtime behavior when the policy authority is unavailable (lab scenario L09 is unexecuted). Decision: the trust anchor for policy bytes and reload/revocation semantics. |

## Privacy and data lifecycle (cross-cutting)

The threat model requires default no payload persistence, no external
telemetry, sanitized audit identifiers only, and no raw descriptions,
prompts, secrets, arguments or responses in routine audit. Current evidence
is scoped to fixtures and offline reports: the data boundary returns only a
fixed finding, the audit witness stores only fixed enums, and the offline
scanner omits command, argument, environment, header and URL values
(`docs/security/FIXTURE_DATA_BOUNDARY.md`,
`docs/architecture/FIXTURE_AUDIT.md`, `docs/FORMATS_PRIVACY.md`). That does
not prove a future runtime persists nothing. Still missing: a retention
rule, separate authorization for opt-in diagnostic captures, handling of
identifiers that may themselves be sensitive, OS credential-store use
instead of a custom vault, and opt-in advisory updates that never upload a
local inventory. No telemetry or external service is added by this matrix.

## Acceptance mapping for #14

Issue #14 asks for a threat model, synthetic fixtures, no secrets persisted
and explicit platform capability gaps, covering DLP, tool integrity, secret
broker, platform sandbox, provenance and CVE correlation with separate
threat/control coverage.

- Threat model: pre-existing in `docs/security/THREAT_MODEL.md` with staged
  boundaries in `docs/adr/0004-security-control-boundaries.md`; this matrix
  is the separate threat/control coverage view over it.
- Synthetic fixtures: the data boundary and audit witness above, both
  synthetic and fail-closed in active fixture modes. DLP, broker and
  sandbox fixtures beyond exact canary/destination matching do not exist.
- No secrets persisted: evidenced only inside those fixtures and offline
  reports, as scoped above; it is not a system-wide claim.
- Platform capability gaps: explicit in the filesystem/network row and in
  the threat model; no platform has a sandbox, and Windows/macOS equivalence
  must never be claimed silently.
- Provenance and CVE correlation: absent; adjacent integrity/SBOM evidence
  remains owned by #17 and is not claimed here.

#14 therefore remains open. Closing it requires maintainer decisions on the
gaps above, implemented controls with their own acceptance criteria, and
lab evidence from #18; a documentation matrix is none of those.

## Non-goals of this document

No real DLP, classifier, secret broker, OS sandbox, audit cryptography,
signature verification or CVE monitor is implemented or claimed. No new
dependency, service, network listener, credential access or persistence is
introduced. Synthetic canaries are the only secret-like values any cited
fixture may see; real secrets must never be supplied to them.
