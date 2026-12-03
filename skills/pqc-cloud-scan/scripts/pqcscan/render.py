"""Markdown output: summary.md (totals only, no resource names) and report.md."""
from __future__ import annotations

from typing import List

from .model import CLOUD_LABELS, CLOUDS

FIX_LABELS = {
    "fix_available": "Fix available",
    "no_fix_yet": "**No fix available yet**",
    "no_fix_without_replacing": "**No fix without replacing it**",
    "unconfirmed": "Fix status unconfirmed",
}
ROW_LABELS = {
    "key_exchange": "Classical key exchange (TLS endpoints, VPNs, SFTP)",
    "data_keys": "Data keys wrapped or encrypted with RSA/ECC",
    "certificates": "Certificates and certificate authorities",
    "signing_keys": "SSH, sign-in and token-signing keys",
    "unknown": "Unknown or provider-managed",
    "safe": "Safe or already hybrid",
    "not_checked": "Checks not run (no access or error)",
}
SCOPE_WORDS = {"aws": ("account", "accounts"), "gcp": ("project", "projects"),
               "azure": ("subscription", "subscriptions")}


def format_hours(lo: float, hi: float) -> str:
    if hi <= 0:
        return "—"
    if hi < 8:
        return f"~{lo:g}–{hi:g} hours"
    if hi < 40:
        return f"~{round(lo / 8, 1):g}–{round(hi / 8, 1):g} days"
    return f"~{round(lo / 40, 1):g}–{round(hi / 40, 1):g} weeks"


def _row(label: str, row: dict) -> str:
    return f"| {label} | " + " | ".join(str(row[c]) for c in CLOUDS) + f" | {row['total']} |"


def _scanned_line(summary: dict) -> str:
    parts = []
    for c in CLOUDS:
        ids = summary["scanned"].get(c, [])
        if not ids:
            continue
        one, many = SCOPE_WORDS[c]
        parts.append(f"{CLOUD_LABELS[c]} {len(ids)} {one if len(ids) == 1 else many}")
    return " · ".join(parts) if parts else "nothing"


def render_summary(summary: dict, meta: dict) -> str:
    rows = summary["rows"]
    fc = summary["fix_status_counts"]
    lines: List[str] = [
        "# Post-quantum exposure: summary",
        "",
        f"Scanned: {_scanned_line(summary)} · {meta.get('date', '')}",
        f"Mode: {meta.get('mode', 'summary')} · pqc-cloud-scan {meta.get('version', '')}",
        "",
        "| | AWS | GCP | Azure | Total |",
        "|---|---:|---:|---:|---:|",
    ]
    flag = (summary.get("flags") or [None])[0]
    if flag:
        lines += [
            f"| **{flag['title']}** | | | | |",
            _row("Keys, certificates and VPN groups on " + ", ".join(flag["curves"][:-1]) + " or a "
                 + flag["curves"][-1] + " (also counted below)", summary["flagged"]),
        ]
    lines += [
        "| **Urgent: can be recorded now, decrypted later** | | | | |",
        _row(ROW_LABELS["key_exchange"], rows["key_exchange"]),
        _row(ROW_LABELS["data_keys"], rows["data_keys"]),
        "| **Later: forgeable only once a quantum computer exists** | | | | |",
        _row(ROW_LABELS["certificates"], rows["certificates"]),
        _row(ROW_LABELS["signing_keys"], rows["signing_keys"]),
        _row(ROW_LABELS["unknown"], rows["unknown"]),
        _row(ROW_LABELS["safe"], rows["safe"]),
        _row(ROW_LABELS["not_checked"], rows["not_checked"]),
        "",
        (f"**Fix status:** {FIX_LABELS['fix_available']}: {fc['fix_available']} · "
         f"{FIX_LABELS['no_fix_yet']}: {fc['no_fix_yet']} · "
         f"{FIX_LABELS['no_fix_without_replacing']}: {fc['no_fix_without_replacing']} · "
         f"{FIX_LABELS['unconfirmed']}: {fc['unconfirmed']}"),
    ]
    if flag:
        seen = ", ".join(f"{k}: {v}" for k, v in summary.get("flagged_curves", {}).items()) or "none found"
        unread = summary.get("curve_unread", {})
        lines.append(f"**{flag['label']}:** {seen}. {flag['reason']}")
        lines.append(f"**Not counted in that row, but likely on the same curves:** {unread.get('key_exchange', 0)} "
                     f"endpoints with classical key exchange (they almost always negotiate Curve25519 or P-256; the "
                     f"scan reads their policy, not the curve) and {unread.get('certificates', 0)} certificates "
                     f"whose key type the scan doesn't read.")
    lo, hi = summary["effort_hours"]
    om = summary["outage_mix"]
    lines.append(f"**Effort for everything fixable:** {format_hours(lo, hi)} of engineer time · "
                 f"**Outage risk:** {om['Low']} Low · {om['Medium']} Medium · {om['High']} High")
    lines.append("")
    if summary["start_here"]:
        lines.append("## Start here")
        for i, g in enumerate(summary["start_here"], 1):
            lines.append(f"{i}. {g['title']}: {g['count']} item{'s' if g['count'] != 1 else ''} · "
                         f"{g['difficulty'] or '—'} · {format_hours(*g['time'])} · "
                         f"Outage risk {g['outage_level'] or '—'}: {g['outage_reason'] or '—'}")
        lines.append("")
    if summary["not_checked"]:
        lines.append(f"{summary['not_checked']} checks didn't run. See `coverage.json` for the reason "
                     f"and the permission that would fix each one.")
        lines.append("")
    if meta.get("mode") == "verbose":
        lines.append("Estimates are guidance, not guarantees. Every resource, console link and fix command "
                     "is in `report.md`.")
    else:
        lines.append("Estimates are guidance, not guarantees. Run with `verbose` for every resource, "
                     "console links and the exact fix commands.")
    return "\n".join(lines) + "\n"


def _sources_line(g: dict) -> str:
    if not g["sources"]:
        return "Sources: none verified yet; treat this guidance as unconfirmed."
    return "Sources: " + " · ".join(f"[{s.get('url', '')}]({s.get('url', '')}) (verified {s.get('verified', '?')})"
                                     for s in g["sources"])


def render_report(result, summary: dict, meta: dict) -> str:
    lines = [render_summary(summary, dict(meta, mode="verbose")).rstrip(), "", "## Findings by type", ""]
    for g in summary["groups"]:
        tag = {"urgent": "Urgent", "later": "Later"}.get(g["urgency"], "Unknown")
        lines.append(f"### [{tag}] {g['title']} ({g['count']})")
        lines.append("")
        lines.append(f"{FIX_LABELS.get(g['fix_status'], g['fix_status'])} · Difficulty: {g['difficulty'] or '—'} · "
                     f"Time for all {g['count']}: {format_hours(*g['time'])} · "
                     f"Outage risk: {g['outage_level'] or '—'}"
                     + (f": {g['outage_reason']}" if g['outage_reason'] else ""))
        lines.append("")
        steps = g["fix_steps"]
        if steps:
            lines.append("How to fix:")
            lines.extend(f"{i}. {s}" for i, s in enumerate(steps, 1))
            lines.append("")
        if g["docs_url"]:
            lines.append(f"Docs: {g['docs_url']}")
        lines.append(_sources_line(g))
        lines.append("")
        for f in g["findings"]:
            where = f"{CLOUD_LABELS.get(f.cloud, f.cloud)} {f.scope} · {f.region}"
            head = f"- **{f.asset_name}** · {where} · `{f.identifier}`"
            if f.flag:
                head += f" · **{f.flag} ({f.curve})**"
            if f.console_url:
                head += f" · [console]({f.console_url})"
            lines.append(head)
            if f.used_by:
                lines.append(f"  - Used by: {', '.join(f.used_by)}")
            if f.fix_command:
                lines.append(f"  - Fix: `{f.fix_command}`")
        lines.append("")
    gaps = [c for c in result.coverage if c.status in ("not_checked", "partial")]
    lines.append("## Coverage gaps")
    lines.append("")
    if not gaps:
        lines.append("Every check ran.")
    for c in gaps:
        extra = f" · grant: {c.permission_needed}" if c.permission_needed else ""
        lines.append(f"- {CLOUD_LABELS.get(c.cloud, c.cloud)} {c.scope} · {c.region} · {c.collector}: "
                     f"{c.status} ({c.reason}){extra}")
    lines.append("")
    lines.append("What this scan doesn't cover yet: see `references/coverage.md` in the skill.")
    return "\n".join(lines) + "\n"
