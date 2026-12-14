"""
Markdown formatting for copyable findings.

This module formats findings identified during an Active Directory assessment.
"""

import re

from ad_kit.core.finding import Finding

_REFERENCE_LINK_PATTERN = re.compile(
    r"\[(?P<label>[^\]\n]+)\]\((?P<url>https?://[^\s\x00-\x1f\x7f\\)]+)\)",
    re.IGNORECASE,
)


def parse_reference_link(reference: str) -> tuple[str, str] | None:
    match = _REFERENCE_LINK_PATTERN.fullmatch(reference)
    return (match.group("label"), match.group("url")) if match else None


def format_reference(reference: str) -> str:
    return reference if parse_reference_link(reference) else f"[{reference}]({reference})"


def format_paragraphs(
    text: str,
) -> str:
    """
    Convert wrapped YAML text into readable report paragraphs.

    Wrapped lines within a paragraph are joined into a single line while
    preserving paragraph breaks and Markdown lists.
    """

    paragraphs = []

    for paragraph in text.split("\n\n"):

        lines = paragraph.splitlines()

        # Markdown list
        if lines and lines[0].lstrip().startswith("-"):

            items = []
            current = ""

            for line in lines:
                stripped = line.strip()

                if stripped.startswith("-"):
                    if current:
                        items.append(current)
                    current = stripped
                else:
                    current += f" {stripped}"

            if current:
                items.append(current)

            paragraphs.append("\n".join(items))
            continue

        paragraphs.append(
            " ".join(
                line.strip()
                for line in lines
            )
        )

    return "\n\n".join(paragraphs)


def _format_table(columns: tuple[str, ...], rows: list[tuple[str, ...]]) -> str:
    def cell(value: str) -> str:
        return (value.replace("\\", "\\\\").replace("|", "\\|")
                .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\r", " ").replace("\n", " "))

    if len(columns) == 1:
        def list_item(value: str) -> str:
            value = (value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                     .replace("\r", " ").replace("\n", " "))
            value = re.sub(r"([\\`*_{}\[\]])", r"\\\1", value)
            value = re.sub(r"^([+\-#])(?=\s)", r"\\\1", value)
            return re.sub(r"^(\d+)([.)])(?=\s)", r"\1\\\2", value)

        return "\n".join(f"- {list_item(row[0])}" for row in rows)

    table_rows = [columns, tuple("---" for _ in columns), *rows]
    return "\n".join(
        "| " + " | ".join(cell(value) for value in row) + " |"
        for row in table_rows
    )


def format_commentary_excerpts(finding: Finding) -> str:
    if not finding.commentary_excerpts or not (
        finding.show_evidence or finding.show_excerpts_when_evidence_hidden
    ):
        return ""
    parts = [finding.commentary_excerpts_introduction]
    for excerpt in finding.commentary_excerpts:
        if excerpt.introduction:
            parts.append(format_paragraphs(excerpt.introduction))
        if excerpt.table:
            parts.append(_format_table(
                excerpt.table.columns,
                excerpt.table.rows[:excerpt.table.display_limit],
            ))
            if excerpt.table.omission_note:
                parts.append(f"**Note:** {excerpt.table.omission_note}")
        elif excerpt.output:
            fence = "`" * max(
                3, max((len(m) for m in re.findall(r"`+", excerpt.output)), default=0) + 1
            )
            parts.append(f"{fence}{excerpt.language}\n{excerpt.output}\n{fence}")
    return "\n\n".join(part for part in parts if part)


def format_commentary(finding: Finding) -> str:
    commentary = format_paragraphs(finding.commentary).strip()
    if finding.commentary_excerpts and (
        finding.show_evidence or finding.show_excerpts_when_evidence_hidden
    ) and finding.commentary_evidence_intro:
        commentary = " ".join(filter(None, (commentary, finding.commentary_evidence_intro)))
    return commentary


def format_evidence(finding: Finding, heading: str) -> str:
    if finding.show_evidence and (
        finding.evidence or finding.evidence_table or finding.additional_evidence_tables
    ):
        parts = [f"{heading} Evidence"] if heading else []
        if finding.evidence_introduction:
            parts.append(finding.evidence_introduction)
        tables = ([finding.evidence_table] if finding.evidence_table else []) + (
            finding.additional_evidence_tables
        )
        for table in tables:
            parts.extend(filter(None, [
                table.introduction,
                _format_table(("Item",), [(item,) for item in table.list_items()])
                if table.list_pairs else
                _format_table(table.columns, table.rows[:table.display_limit]),
                f"**Note:** {table.omission_note}" if table.omission_note else "",
            ]))
        if finding.evidence:
            parts.append("\n".join(
                f"{index}. {item}" for index, item in enumerate(finding.evidence, start=1)
            ))
        return "\n\n".join(parts)
    return ""


def format_finding_sections(finding: Finding, *, heading_level: int = 1) -> dict[str, str]:
    """Format independently copyable sections, including their related lists."""
    heading = "#" * heading_level
    subheading = "#" * (heading_level + 2)
    sections = {}

    evidence_heading = "" if finding.evidence_in_commentary else heading
    evidence = format_evidence(
        finding, evidence_heading if finding.show_evidence_heading else ""
    )
    if finding.commentary or finding.commentary_after_excerpts or (
        finding.commentary_note or finding.technical_details
    ) or (
        finding.show_affected_assets and finding.affected_assets
    ) or (finding.evidence_in_commentary and evidence) or (
        finding.commentary_excerpts
        and (finding.show_evidence or finding.show_excerpts_when_evidence_hidden)
    ):
        parts = [f"{heading} Commentary", format_commentary(finding)]
        if finding.commentary_note and not finding.commentary_note_after_evidence:
            parts.append(f"**Note**: {format_paragraphs(finding.commentary_note)}")
        if finding.show_affected_assets and finding.affected_assets:
            parts.extend([
                *(
                    ["The following assets were identified:"]
                    if finding.show_assets_introduction else []
                ),
                _format_table(("Asset",), [(asset,) for asset in finding.affected_assets]),
            ])
        excerpts = format_commentary_excerpts(finding)
        if excerpts:
            parts.append(excerpts)
        if finding.commentary_after_excerpts:
            parts.append(format_paragraphs(finding.commentary_after_excerpts))
        if finding.evidence_in_commentary and evidence:
            parts.append(evidence)
        if finding.commentary_note and finding.commentary_note_after_evidence:
            parts.append(f"**Note**: {format_paragraphs(finding.commentary_note)}")
        if finding.technical_details:
            parts.append(
                "#### Technical details\n\n" + format_paragraphs(finding.technical_details)
            )
        sections["Commentary"] = "\n\n".join(part for part in parts if part)

    if evidence and not finding.evidence_in_commentary:
        sections["Evidence"] = evidence

    if finding.remediation or finding.references:
        parts = [f"{heading} Remediation", format_paragraphs(finding.remediation)]
        if finding.references:
            parts.extend([
                f"{subheading} References",
                "\n".join(f"- {format_reference(reference)}" for reference in finding.references),
            ])
        sections["Remediation"] = "\n\n".join(part for part in parts if part)

    return sections


def format_findings(findings: list[Finding]) -> str:
    """Format findings as Markdown without a report-level heading."""
    formatted = []
    for finding in findings:
        sections = format_finding_sections(finding, heading_level=3)
        formatted.append(
            "\n\n".join([f"## {finding.id} - {finding.title}", *sections.values()])
        )
    return "\n\n".join(formatted) + ("\n" if formatted else "")