"""
Finding model.

This module defines the canonical finding structure used throughout AD-Kit. 
Finding definitions are loaded from YAML files, populated during assessment
checks, and consumed by reporting modules.
"""

import re
from dataclasses import dataclass, field


def row_patterns(finding: "Finding", column: int = 0) -> tuple[str, ...]:
    """Highlight patterns for the evidence-table values of one column."""
    table = finding.evidence_table
    if table is None:
        return ()
    values = {
        str(row[column]).rsplit("\\", 1)[-1]
        for row in table.rows
        if len(row) > column and str(row[column]).strip() not in ("", "-")
    }
    return tuple(re.escape(value) for value in sorted(values))


@dataclass
class EvidenceTable:
    introduction: str
    columns: tuple[str, ...]
    rows: list[tuple[str, ...]]


@dataclass
class ScreenshotEvidence:
    summary: str
    fields: list[tuple[str, str]]
    highlighted_field: str = ""


@dataclass
class ScreenshotStep:
    title: str
    output: str = ""
    highlights: tuple[str, ...] = ()


@dataclass
class Finding:
    """
    Represents a security finding identified during an
    Active Directory assessment.

    Attributes:
        id:
            Unique finding identifier.

        title:
            Human-readable finding title.

        commentary:
            Description of the identified security
            issue and its potential impact.

        remediation:
            Recommended remediation guidance.

        affected_assets:
            Assets affected by the finding.

        show_affected_assets:
            Whether the affected asset list is displayed in reports.

        show_assets_introduction:
            Whether the affected asset table is preceded by a generic introduction.
            Disabled when the commentary already introduces the table.

        show_evidence:
            Whether the evidence section is displayed in reports.

        evidence_in_commentary:
            Whether evidence is displayed within commentary instead of separately.

        show_evidence_heading:
            Whether an Evidence heading is displayed before evidence content.

        commentary_note:
            Optional note displayed after the commentary.

        references:
            External references and supporting
            documentation.

        evidence_table:
            Optional tabular evidence with an introduction.

        evidence_introduction:
            Optional introduction to the evidence list.

        screenshot_evidence:
            Optional structured evidence cards for the HTML report.

        screenshot_steps:
            Ordered, redacted check output for the HTML screenshot view.
    """

    id: str
    title: str

    commentary: str
    remediation: str

    affected_assets: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    evidence_table: EvidenceTable | None = None
    evidence_introduction: str = ""
    show_affected_assets: bool = True
    show_assets_introduction: bool = True
    commentary_note: str = ""
    show_evidence: bool = True
    evidence_in_commentary: bool = False
    screenshot_evidence: list[ScreenshotEvidence] = field(default_factory=list)
    screenshot_steps: list[ScreenshotStep] = field(default_factory=list)
    show_evidence_heading: bool = True