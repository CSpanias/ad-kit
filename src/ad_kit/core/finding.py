"""
Finding model.

This module defines the canonical finding structure used throughout AD-Kit. 
Finding definitions are loaded from YAML files, populated during assessment
checks, and consumed by reporting modules.
"""

from dataclasses import dataclass, field


@dataclass
class EvidenceTable:
    introduction: str
    columns: tuple[str, ...]
    rows: list[tuple[str, ...]]
    display_limit: int | None = None
    omission_note: str = ""
    list_pairs: bool = False

    def list_items(self) -> list[str]:
        return [
            f"{row[0]} ({row[1]})" if len(row) > 1 and row[1] not in {"", "-"} else row[0]
            for row in self.rows[:self.display_limit]
        ]


@dataclass
class ScreenshotEvidence:
    summary: str
    fields: list[tuple[str, str]]
    highlighted_field: str = ""


@dataclass
class CommentaryExcerpt:
    introduction: str
    output: str = ""
    language: str = ""
    table: EvidenceTable | None = None


@dataclass
class ScreenshotStep:
    title: str
    output: str = ""
    highlights: tuple[str, ...] = ()
    new_card: bool = False
    """Start a new screenshot card at this step instead of appending to the
    previous one. Steps of the same finding default to sharing a single card
    (used for sequential narratives such as MAQ's numbered steps); set this
    for an unrelated step, such as a finding's second, independent evidence
    item."""
    wide: bool = False
    """Render this step's card with a wider max-width, for evidence whose
    lines wrap heavily in the default card width."""
    wrap: bool = True
    """Whether this step's output wraps at the card width.
    Screenshot table cells do not wrap."""
    width: int | None = None
    """Set the card width in pixels for narrow evidence. Image cards with
    tables may expand beyond this width to keep table cells unwrapped."""
    table: EvidenceTable | None = None
    highlighted_rows: tuple[int, ...] = ()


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
            Whether the affected asset list is preceded by a generic introduction.
            Disabled when the commentary already introduces the list.

        show_evidence:
            Whether the evidence section is displayed in reports.

        evidence_in_commentary:
            Whether evidence is displayed within commentary instead of separately.

        show_evidence_heading:
            Whether an Evidence heading is displayed before evidence content.

        commentary_note:
            Optional note displayed after the commentary.

        commentary_note_after_evidence:
            Whether the commentary note follows evidence displayed in commentary.

        commentary_excerpts:
            Captured or summarised output displayed before commentary evidence.

        commentary_excerpts_introduction:
            Introduction displayed before commentary excerpts when present.

        commentary_evidence_intro:
            Sentence appended to the commentary before its captured excerpts.

        commentary_after_excerpts:
            Narrative displayed after commentary excerpts and before evidence lists.

        show_excerpts_when_evidence_hidden:
            Whether commentary excerpts are shown when other evidence is hidden.

        technical_details:
            Optional technical details displayed at the end of the commentary.

        references:
            External references and supporting
            documentation.

        evidence_table:
            Optional tabular evidence with an introduction.

        additional_evidence_tables:
            Additional evidence tables or lists displayed after evidence_table.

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
    additional_evidence_tables: list[EvidenceTable] = field(default_factory=list)
    technical_details: str = ""
    commentary_note_after_evidence: bool = False
    commentary_excerpts: list[CommentaryExcerpt] = field(default_factory=list)
    commentary_excerpts_introduction: str = ""
    show_excerpts_when_evidence_hidden: bool = False
    commentary_after_excerpts: str = ""
    commentary_evidence_intro: str = ""