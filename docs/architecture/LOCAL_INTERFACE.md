# Local interface foundation

Refs #15, DEC-009. Initial read-only console summary of an explicit offline inventory:

    python -m mcp_guardian examples/config.json > snapshot.json
    python -m mcp_guardian_status snapshot.json --language pt-BR

The view emits only aggregate counts and static localized text, without raw aliases or escape sequences from input. Unknown declarations remain unknown. It does not claim active protection or consume runtime policy/approval state. No writes, browser, listener, telemetry or network. The packaged CLI entry point is mcp-guardian-status. It still provides offline counts only; it is not a TUI, desktop or runtime monitor.

Optional aggregate review sections reuse the existing offline comparison and policy evaluation functions:

    python -m mcp_guardian_status snapshot.json --baseline previous.json --policy examples/review-policy.json --stable-aliases --language pt-BR

The baseline and policy may be supplied independently. Both require explicit stable-alias confirmation; snapshot-local pseudonyms are not suitable. The change section counts additions, removals, transport changes and unknown transports before/after. The policy section counts offline allow, deny and unknown findings; none authorize operations. The original inventory-only invocation and output remain unchanged. Exit 0 means the view was successfully rendered, not that the environment is safe or that every finding allows; malformed inputs or missing alias confirmation exit 2 without a partial report. No live discovery, mutation, policy enforcement or approval controls are implemented.

Machine-readable output emits the same aggregate counts and nothing else:

    python -m mcp_guardian_status snapshot.json --json

The JSON report carries inventory totals by transport, the optional change and policy-finding counts (policy findings explicitly marked as not authorization) and `active_protection: not_assessed`. It contains no aliases, identifiers, paths or input text, and invalid input still exits 2 without a partial report. It is a rendering of the offline counts, not a runtime status API.

Future TUI and native desktop must be clients of the authenticated Rust control process, never independent authorization engines. A separate trusted approval surface must bind exact operations and present identity, destination, parameter summary, expiry and policy revision. It must not let untrusted agent text impersonate controls; default deny on unavailable authority. Privileged requests, approval and lockdown require a separate reviewed IPC contract. Enterprise web is optional, disabled by default. No UI framework selected yet.

Accessibility, keyboard navigation, Portuguese/English localization, minimal data rendering and clear separation between observation, simulation and enforcement are requirements. GUI and trusted approval workflows are not implemented by this prototype.
