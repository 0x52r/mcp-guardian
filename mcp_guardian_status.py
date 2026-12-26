"""Read-only, local console overview of an explicitly supplied inventory."""
import json
from pathlib import Path

from mcp_guardian_review import (
    compare_snapshots, evaluate_policy, normalize_snapshot, read_json, SafeParser,
)


def summarize(data):
    entries = normalize_snapshot(data)
    return {kind: sum(value == kind for value in entries.values())
            for kind in ("stdio", "remote", "unknown")}


def render(counts, language="en"):
    if language == "pt-BR":
        title, total, local, remote, unknown, notice = (
            "MCP Guardian | Inventário offline", "Servidores", "Local (stdio)",
            "Remoto", "Desconhecido", "Proteção ativa: não avaliada")
    elif language == "en":
        title, total, local, remote, unknown, notice = (
            "MCP Guardian | Offline inventory", "Servers", "Local (stdio)",
            "Remote", "Unknown", "Active protection: not assessed")
    else:
        raise ValueError("invalid language")
    return "\n".join((title, "-" * 40,
                      f"{total}: {sum(counts.values())}",
                      f"{local}: {counts['stdio']}",
                      f"{remote}: {counts['remote']}",
                      f"{unknown}: {counts['unknown']}", "", notice))


def summarize_changes(baseline, snapshot):
    report = compare_snapshots(baseline, snapshot)
    return {key: len(report[key]) for key in
            ("added", "removed", "changed", "unknown_before", "unknown_after")}


def summarize_policy(snapshot, policy):
    findings = evaluate_policy(snapshot, policy)["findings"]
    return {decision: sum(item["decision"] == decision for item in findings)
            for decision in ("allow", "deny", "unknown")}


def render_review(changes, policy, language):
    """Render only aggregate counts; policy findings are not authorizations."""
    if language == "en":
        change_title = "Offline inventory changes (baseline to current)"
        change_labels = ("Added", "Removed", "Transport changed",
                         "Unknown before", "Unknown now")
        policy_title = "Offline policy findings (not authorization)"
        policy_labels = ("Allow findings", "Deny findings", "Unknown findings")
    elif language == "pt-BR":
        change_title = "Mudanças offline no inventário (base para atual)"
        change_labels = ("Adicionados", "Removidos", "Transporte alterado",
                         "Desconhecidos antes", "Desconhecidos agora")
        policy_title = "Resultados da política offline (não são autorizações)"
        policy_labels = ("Permissões indicadas", "Negações indicadas",
                         "Resultados desconhecidos")
    else:
        raise ValueError("invalid language")
    sections = []
    for counts, title, keys, labels in (
        (changes, change_title, ("added", "removed", "changed",
                                 "unknown_before", "unknown_after"), change_labels),
        (policy, policy_title, ("allow", "deny", "unknown"), policy_labels),
    ):
        if counts is not None:
            sections.append("\n".join([title] + [
                f"{label}: {counts[key]}" for key, label in zip(keys, labels)
            ]))
    return "\n\n".join(sections)


def render_json(counts, changes=None, policy=None):
    """Aggregate counts only; never identifiers, aliases or input text."""
    report = {
        "schema_version": 1,
        "inventory": {"total": sum(counts.values()), **counts},
        "active_protection": "not_assessed",
    }
    if changes is not None:
        report["changes"] = dict(changes)
    if policy is not None:
        report["policy_findings"] = {**policy, "authorization": False}
    return json.dumps(report, ensure_ascii=False, sort_keys=True)


def main():
    parser = SafeParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--language", choices=("en", "pt-BR"), default="en")
    parser.add_argument("--baseline", type=Path, help="Compare with an explicit baseline snapshot.")
    parser.add_argument("--policy", type=Path, help="Summarize findings from an explicit offline policy.")
    parser.add_argument("--json", action="store_true",
                        help="Emit aggregate counts as JSON instead of text.")
    parser.add_argument("--stable-aliases", action="store_true",
                        help="Confirm aliases are stable, not snapshot-local pseudonyms.")
    args = parser.parse_args()
    if (args.baseline is not None or args.policy is not None) and not args.stable_aliases:
        parser.error("stable aliases required for review")
    try:
        # Counts only: never render untrusted identifiers or terminal sequences.
        snapshot = read_json(args.snapshot)
        counts = summarize(snapshot)
        changes = (summarize_changes(read_json(args.baseline), snapshot)
                   if args.baseline is not None else None)
        policy = (summarize_policy(snapshot, read_json(args.policy))
                  if args.policy is not None else None)
        # Do not emit a partial overview if a requested review was invalid.
        if args.json:
            print(render_json(counts, changes, policy))
        else:
            overview = render(counts, args.language)
            review = render_review(changes, policy, args.language)
            print(overview + ("\n\n" + review if review else ""))
    except (OSError, ValueError, UnicodeError):
        parser.exit(2, "error: invalid or unsupported status input\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
