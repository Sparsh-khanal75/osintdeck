"""Aggregate results into a summary and export them as JSON or Markdown."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from osintdeck import __version__
from osintdeck.core.models import ModuleResult, Severity

SEVERITY_WEIGHT = {
    Severity.INFO: 0,
    Severity.LOW: 2,
    Severity.MEDIUM: 6,
    Severity.HIGH: 15,
    Severity.CRITICAL: 30,
}
SEVERITY_ICON = {
    Severity.INFO: "ℹ️",
    Severity.LOW: "🟢",
    Severity.MEDIUM: "🟡",
    Severity.HIGH: "🟠",
    Severity.CRITICAL: "🔴",
}


def summarize(results: list[ModuleResult]) -> dict[str, Any]:
    counts = {s.value: 0 for s in Severity}
    for result in results:
        for finding in result.findings:
            counts[finding.severity.value] += 1
    risk = min(100, sum(SEVERITY_WEIGHT[Severity(k)] * v for k, v in counts.items()))
    level = (
        "critical" if risk >= 60 else "high" if risk >= 35 else "medium" if risk >= 15 else "low"
    )
    return {
        "modules_run": len(results),
        "modules_ok": sum(r.status == "ok" for r in results),
        "modules_failed": sum(r.status == "error" for r in results),
        "modules_skipped": sum(r.status == "skipped" for r in results),
        "findings": counts,
        "risk_score": risk,
        "risk_level": level,
    }


def build_report(target: str, results: list[ModuleResult]) -> dict[str, Any]:
    return {
        "tool": "osintdeck",
        "version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "target": target,
        "summary": summarize(results),
        "results": [r.model_dump(mode="json") for r in results],
    }


def to_json(target: str, results: list[ModuleResult], indent: int = 2) -> str:
    return json.dumps(build_report(target, results), indent=indent, ensure_ascii=False)


def to_markdown(target: str, results: list[ModuleResult]) -> str:
    report = build_report(target, results)
    s = report["summary"]
    finding_counts = ", ".join(f"{k} {v}" for k, v in s["findings"].items() if v) or "none"
    lines = [
        f"# OSINTdeck report — `{target}`",
        "",
        f"Generated {report['generated_at']} by OSINTdeck v{__version__}.",
        "",
        "## Summary",
        "",
        f"- **Risk:** {s['risk_level'].upper()} ({s['risk_score']}/100)",
        f"- **Modules:** {s['modules_ok']} ok, {s['modules_failed']} failed, "
        f"{s['modules_skipped']} skipped",
        f"- **Findings:** {finding_counts}",
        "",
    ]
    for result in sorted(results, key=lambda r: -r.max_severity.rank):
        lines += [f"## {result.module}", ""]
        if result.status != "ok":
            lines += [f"_{result.status}: {result.error}_", ""]
            continue
        if result.findings:
            lines += ["| Severity | Finding | Detail |", "|---|---|---|"]
            for f in result.findings:
                lines.append(
                    f"| {SEVERITY_ICON[f.severity]} {f.severity} "
                    f"| {_cell(f.title)} | {_cell(f.detail)} |"
                )
            lines.append("")
        lines += [
            "<details><summary>Raw data</summary>",
            "",
            "```json",
            json.dumps(result.data, indent=2, ensure_ascii=False, default=str)[:20_000],
            "```",
            "</details>",
            "",
        ]
    return "\n".join(lines)


def _cell(value: str) -> str:
    """Escape a value for a Markdown table cell."""
    return value.replace("|", "\\|").replace("\n", " ")
