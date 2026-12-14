"""
JSON findings export.

Exports assessment findings in a machine-readable format suitable for
integration with external reporting platforms:

    {"findings": [{"id": ..., "description": ...}, ...]}
"""

import json
from pathlib import Path

from ad_kit.core.finding import Finding
from ad_kit.reporting.markdown import (
    _format_table,
    format_commentary,
    format_commentary_excerpts,
    format_evidence,
    format_paragraphs,
)

_findings: list[dict[str, str]] = []


def integration_finding(finding: Finding) -> dict[str, str]:
    """Convert a finding to the integration export format."""
    description = format_commentary(finding)
    if finding.show_affected_assets and not finding.show_assets_introduction:
        assets = _format_table(("Asset",), [(asset,) for asset in finding.affected_assets])
        description = "\n\n".join(part for part in (description, assets) if part)
    if finding.commentary_note and not finding.commentary_note_after_evidence:
        note = "**Note**: " + format_paragraphs(finding.commentary_note).strip()
        description = "\n\n".join(part for part in (description, note) if part)
    excerpts = format_commentary_excerpts(finding)
    description = "\n\n".join(part for part in (description, excerpts) if part)
    if finding.commentary_after_excerpts:
        description = "\n\n".join(filter(None, (
            description, format_paragraphs(finding.commentary_after_excerpts),
        )))
    if finding.evidence_in_commentary:
        evidence = format_evidence(finding, "")
        description = "\n\n".join(part for part in (description, evidence) if part)
    if finding.commentary_note and finding.commentary_note_after_evidence:
        note = "**Note**: " + format_paragraphs(finding.commentary_note).strip()
        description = "\n\n".join(part for part in (description, note) if part)
    if finding.technical_details:
        details = "#### Technical details\n\n" + format_paragraphs(finding.technical_details)
        description = "\n\n".join(part for part in (description, details) if part)
    return {"id": finding.id, "description": description}


def collect(findings: list[Finding]) -> None:
    """Collect all findings using their YAML IDs and commentary."""
    _findings.extend(integration_finding(finding) for finding in findings)


def reset() -> None:
    """Clear collected findings before starting a new run."""
    _findings.clear()


def get_findings() -> list[dict[str, str]]:
    """Return collected integration findings in a stable order."""
    return sorted(
        _findings,
        key=lambda item: (item["id"].casefold(), item["description"].casefold()),
    )


def write_findings(path: str | Path) -> None:
    """Write the collected findings to a JSON file."""
    output = {"findings": get_findings()}
    Path(path).write_text(
        json.dumps(output, indent=4) + "\n",
        encoding="utf-8",
    )
