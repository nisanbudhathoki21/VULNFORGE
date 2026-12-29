"""Render a Web/API investigation summary as Markdown. Only recorded fields are printed."""
from __future__ import annotations

from typing import Any, Dict, List


def render_markdown(summary: Dict[str, Any], *, title: str = "Web/API authorization investigation") -> str:
    lines: List[str] = [f"# {title}", ""]
    counts = summary.get("counts", {})
    lines += ["## Result counts", ""]
    lines += [f"- {k}: {v}" for k, v in counts.items()]
    lines += [f"- HTTP requests sent through the governed Requester: {summary.get('requests', 0)}", ""]
    lines += ["## Findings", ""]
    if not summary.get("findings"):
        lines += ["No findings were recorded.", ""]
    for f in summary.get("findings", []):
        lines += [
            f"### {f['finding_id']}: {f['classification']} — broken object-level authorization",
            "",
            f"- Endpoint: `{f['endpoint']}` (object kind: {f.get('kind')})",
            f"- Object id: {f['object_id']} (owned by principal `{f['owner']}`)",
            f"- Accessed by principal: `{f['attacker']}`",
            "- Checks: " + ", ".join(f"{k}={v}" for k, v in sorted(f.get("checks", {}).items())),
            f"- Evidence file: `{f.get('evidence_file')}`",
        ]
        if f.get("notes"):
            lines += [f"- Notes: {'; '.join(f['notes'])}"]
        lines += [""]
    lines += ["## Rejected hypotheses (secure behaviour recorded)", ""]
    rej = summary.get("rejected_hypotheses", [])
    if not rej:
        lines += ["None.", ""]
    for r in rej:
        lines += [f"- `{r['endpoint']}` object {r['object_id']} requested by `{r['attacker']}`: "
                  f"HTTP {r['probe_status']} ({r['reason']}); evidence seq {r['evidence_seq']}"]
    lines += ["", "## Investigation relationships", ""]
    if not summary.get("relationships"):
        lines += ["None."]
    for r in summary.get("relationships", []):
        extra = f" via `{r['helper']}`" if r.get("helper") else ""
        lines += [f"- `{r['from']}` → `{r['to']}` ({r['relation']}{extra})"]
    lines += ["", "## Source and runtime discrepancies", ""]
    disc = summary.get("discrepancies", [])
    if not disc:
        lines += ["None recorded."]
    for d in disc:
        lines += [f"- `{d['endpoint']}`: source says {d['source_guard']}, runtime {d['runtime']}"]
    lines += ["", "## Reach path", ""]
    for path, via in sorted(summary.get("reached_via", {}).items()):
        lines += [f"- `{path}` reached from `{via['from']}` after {via['finding']}"]
    lines += ["", "## Limits", "",
              "- Tested against a local synthetic lab only. No external system was contacted.",
              "- Object identifiers come from bounded seed values, not a full enumeration.",
              "- The verifier re-checks stored evidence; it does not replace a human review.", ""]
    return "\n".join(lines)


def render_xss_markdown(summary: Dict[str, Any], accuracy: Dict[str, Any], *,
                        title: str = "Reflected XSS investigation") -> str:
    """Markdown for a reflected-XSS investigation. Every line comes from recorded results or measured accuracy."""
    lab = summary.get("lab", {})
    v = summary.get("validator", {})
    lines: List[str] = [f"# {title}", ""]
    lines += [f"- Target: `{lab.get('base_url', 'unknown')}` (lab: {lab.get('kind', 'unknown')}, source: `{lab.get('source', 'none')}`)",
              f"- Browser validator: Chromium {v.get('browser')}; positive control executed={v.get('positive_executed')}, "
              f"negative control executed={v.get('negative_executed')}",
              f"- HTTP requests through the governed Requester: {summary.get('requests', 0)}", ""]
    lines += ["## Results", "", "| Classification | Count |", "|---|---|"]
    lines += [f"| {k} | {n} |" for k, n in summary.get("counts", {}).items()]
    lines += [""]
    lines += ["## Root causes", ""]
    if not summary.get("root_causes"):
        lines += ["No positive root cause was recorded.", ""]
    for rc in summary.get("root_causes", []):
        where = f"`{rc['source_file']}:{rc['source_line']}`" if rc.get("source_file") else "no source attribution"
        lines += [f"### {rc['root_id']}: {rc['classification']} — sink `{rc['sink'] or 'unattributed'}` ({where})", ""]
        for inst in rc["instances"]:
            lines += [f"- {inst['finding_id']}: {inst['method']} `{inst['endpoint']}` parameter `{inst['parameter']}` ({inst['classification']})"]
        lines += [""]
    lines += ["## Findings", ""]
    for f in summary.get("findings", []):
        w = f.get("winner") or {}
        lines += [f"### {f['finding_id']}: {f['classification']} — `{f['method']} {f['endpoint']}` parameter `{f['parameter']}`", "",
                  f"- Reason: {f['reason']}",
                  f"- Location: {f['location']}; contexts: {', '.join(c['kind'] for c in f.get('contexts', [])) or 'none'}",
                  f"- Winning candidate: `{w.get('template', 'none')}` (context {w.get('context', 'n/a')})",
                  f"- Replay reproduced: {(f.get('replay') or {}).get('reproduced')}",
                  f"- Controls: encoded markup executed={f.get('controls', {}).get('encoded_markup_executed')}",
                  f"- Saved response: `{f.get('body_file')}` (sha256 {str(f.get('body_sha256'))[:16]}…)",
                  f"- Evidence: `{f.get('evidence_file', '')}`"]
        if f.get("source_note"):
            lines += [f"- Source note: {f['source_note']}"]
        lines += [""]
    lines += ["## Rejected hypotheses", ""]
    for r in summary.get("rejected_hypotheses", []):
        lines += [f"- `{r['endpoint']}` parameter `{r['parameter']}`: {r['reason']}"]
    lines += [""]
    lines += ["## Source notes (static flags that the browser did not confirm)", ""]
    for n in summary.get("source_notes", []):
        lines += [f"- `{n['endpoint']}` `{n['parameter']}`: {n['note']}"]
    if not summary.get("source_notes"):
        lines += ["None."]
    lines += ["", "## Relationships", ""]
    for rel in summary.get("relationships", []):
        extra = f" via `{rel['sink']}`" if rel.get("sink") else ""
        lines += [f"- `{rel['from']}` → `{rel['to']}` ({rel['relation']}{extra})"]
    lines += ["", "## Accuracy against labelled ground truth", ""]
    lines += [f"- Entries: {accuracy.get('entries')}; tested: {accuracy.get('tested')}; inconclusive: {accuracy.get('inconclusive')}",
              f"- TP {accuracy.get('tp')}, FP {accuracy.get('fp')}, FN {accuracy.get('fn')}, TN {accuracy.get('tn')}",
              f"- Precision {accuracy.get('precision')}, recall {accuracy.get('recall')}",
              f"- Reproduction rate of Confirmed findings: {accuracy.get('reproduction_rate')}",
              f"- Root-cause exact matches: {accuracy.get('root_causes', {}).get('exact')} of {accuracy.get('root_causes', {}).get('expected')}",
              f"- Source flags: {accuracy.get('source', {}).get('flagged_endpoints')} flagged, precision {accuracy.get('source', {}).get('precision')}, recall {accuracy.get('source', {}).get('recall')}",
              "- Labels describe this lab only. These numbers do not generalise to other applications.", ""]
    if summary.get("unsupported"):
        lines += ["## Unsupported source patterns", ""]
        lines += [f"- {u}" for u in summary["unsupported"]]
        lines += [""]
    return "\n".join(lines)
