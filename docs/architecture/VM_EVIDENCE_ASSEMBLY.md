# VM evidence assembly

Refs #18, DEC-011 option C. Run `python lab/manifest_assembler.py spec.json --expected-commit <SHA> --artifacts-root <dir>` from an authorized checkout. This converts explicitly supplied, retained evidence files into the versioned manifest consumed by `lab/evidence_contract.py`. It does not provision or execute a VM and does not authenticate the artifacts.

The strict v1 input spec has exactly `schema_version`, `environment` and `scenarios`. Environment labels are sanitized (`hypervisor`, `client_guest`, `candidate_guest`, `snapshot`) and one `isolation_artifact` names a retained record. Each of L01–L12 appears exactly once with `pass`, `fail` or `not_run`. An executed entry requires two UTC timestamps and three artifact names (`baseline_artifact`, `candidate_artifact`, `witness_artifact`); a `not_run` entry requires null timestamps and null artifact names.

Artifact names are bounded relative paths only: absolute paths, backslashes, empty or `.`/`..` segments, oversized names and anything resolving outside the artifacts root are rejected. Files are read as raw bytes with a one-megabyte bound, hashed with SHA-256 and never interpreted, executed or copied into the manifest. The candidate commit is taken only from the caller's `--expected-commit` (40 lowercase hex characters); it is never inferred from supplied files. The assembled manifest is passed through `evidence_contract.summarize` before output, so ambiguous or incomplete metadata is rejected.

Exit codes mirror the validator: `0` for well-formed metadata reporting all scenarios passed, `3` for valid metadata with failed or unexecuted scenarios, `2` for invalid or unavailable input. The output manifest contains no paths, credentials, raw payloads or artifact contents.

Not covered: artifact authenticity, isolation verification, snapshot identity, observation correctness, provenance, human acceptance and any runtime protection claim. Digests detect drift against a trusted reference; an authorized maintainer must independently verify the retained records and approve the exact candidate SHA before #18 can be closed. See `docs/LAB_VM_PLAYBOOK.md` for the authorized execution sequence.
