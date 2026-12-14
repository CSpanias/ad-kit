"""Self-contained HTML findings report."""

import re
from html import escape
from pathlib import Path

from ad_kit.core.finding import EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.util import count_form
from ad_kit.reporting.introductions import (
    group_findings,
    group_introduction,
    group_remediation_introduction,
    group_title,
)
from ad_kit.reporting.markdown import (
    format_commentary,
    format_finding_sections,
    format_findings,
    format_paragraphs,
    parse_reference_link,
)


def _copy_controls(markdown: str, label: str) -> str:
    return (
        '<div class="copy-controls">'
        f'<button type="button" class="copy" aria-label="Copy {label} Markdown">'
        "Copy Markdown</button> "
        '<span class="status" aria-live="polite"></span>'
        f'<textarea class="copy-text" hidden>{escape(markdown)}</textarea>'
        "</div>"
    )


def _list_section(title: str, items: list[str], *, ordered: bool = False) -> str:
    if not items:
        return ""
    tag = "ol" if ordered else "ul"
    entries = "".join(f"<li>{escape(item)}</li>" for item in items)
    heading = f"<h3>{title}</h3>" if title else ""
    return f"{heading}<{tag}>{entries}</{tag}>"


def _references_section(references: list[str]) -> str:
    if not references:
        return ""
    entries = []
    for reference in references:
        parsed_link = parse_reference_link(reference)
        if parsed_link:
            label, url = parsed_link
            text = (
                f'<a href="{escape(url)}" target="_blank" rel="noopener noreferrer">'
                f"{escape(label)}</a>"
            )
        else:
            text = escape(reference)
        if not parsed_link and re.fullmatch(
            r"https?://[^\s\x00-\x1f\x7f\\]+", reference, re.IGNORECASE
        ):
            text = f'<a href="{text}" target="_blank" rel="noopener noreferrer">{text}</a>'
        entries.append(f"<li>{text}</li>")
    return f"<h3>References</h3><ul>{''.join(entries)}</ul>"


def _evidence_table(
    table: EvidenceTable, *, include_introduction: bool = True
) -> str:
    introduction = (
        f"<p>{escape(table.introduction)}</p>"
        if include_introduction and table.introduction else ""
    )
    displayed = table.rows[:table.display_limit]
    if table.list_pairs:
        content = _list_section("", table.list_items())
    elif len(table.columns) == 1:
        content = _list_section("", [row[0] for row in displayed])
    else:
        headers = "".join(f"<th>{escape(value)}</th>" for value in table.columns)
        rows = "".join(
            "<tr>" + "".join(f"<td>{escape(value)}</td>" for value in row) + "</tr>"
            for row in displayed
        )
        content = (
            '<div class="table-container"><table>'
            f"<thead><tr>{headers}</tr></thead><tbody>{rows}</tbody>"
            "</table></div>"
        )
    return (
        introduction + content
        + (
            f"<p><strong>Note:</strong> {escape(table.omission_note)}</p>"
            if table.omission_note else ""
        )
    )


def _assets_table(assets: list[str], *, include_introduction: bool = True) -> str:
    return _evidence_table(EvidenceTable(
        "The following assets were identified:",
        ("Asset",),
        [(asset,) for asset in assets],
    ), include_introduction=include_introduction)


def _evidence_body(finding: Finding) -> str:
    body = (
        f"<p>{escape(finding.evidence_introduction)}</p>"
        if finding.evidence_introduction else ""
    )
    if finding.evidence_table:
        body += _evidence_table(finding.evidence_table)
    for table in finding.additional_evidence_tables:
        body += _evidence_table(table)
    return body + _list_section("", finding.evidence, ordered=True)


def _highlight_output(step: ScreenshotStep) -> str:
    """Escape the output and mark the lines matching the step's proof patterns."""
    # Patterns run over the whole output so they can use look-arounds across lines.
    raw_lines = step.output.split("\n")
    starts = [0]
    for line in raw_lines:
        starts.append(starts[-1] + len(line) + 1)
    marked: set[int] = set()
    partial: dict[int, list[tuple[int, int]]] = {}
    for pattern in step.highlights:
        for match in re.finditer(pattern, step.output, re.IGNORECASE | re.MULTILINE):
            if match.end() == match.start():
                continue
            if "hl" in match.re.groupindex and match.group("hl"):
                # A named "hl" group marks only that part of its line.
                index = next(
                    i for i in range(len(raw_lines)) if starts[i + 1] > match.start("hl")
                )
                partial.setdefault(index, []).append(
                    (match.start("hl") - starts[index], match.end("hl") - starts[index])
                )
                continue
            for index in range(len(raw_lines)):
                if starts[index] < match.end() and starts[index + 1] > match.start():
                    marked.add(index)
    lines = []
    for index, line in enumerate(raw_lines):
        if index in marked:
            text = f'<mark class="screenshot-proof">{escape(line)}</mark>'
        elif index in partial:
            text, position = "", 0
            for begin, end in sorted(partial[index]):
                if begin < position:
                    continue
                text += escape(line[position:begin])
                text += f'<mark class="screenshot-proof">{escape(line[begin:end])}</mark>'
                position = end
            text += escape(line[position:])
        else:
            text = escape(line)
        lines.append(text)
    return "\n".join(lines)


def _screenshot_table(step: ScreenshotStep) -> str:
    if step.table is None:
        return ""
    headers = "".join(f"<th>{escape(column)}</th>" for column in step.table.columns)
    rows = []
    for index, row in enumerate(step.table.rows[:step.table.display_limit]):
        cells = []
        for value in row:
            text = escape(value)
            if index in step.highlighted_rows:
                text = f'<mark class="screenshot-proof">{text}</mark>'
            cells.append(f"<td>{text}</td>")
        rows.append(f"<tr>{''.join(cells)}</tr>")
    return (
        (f"<p>{escape(step.table.introduction)}</p>" if step.table.introduction else "")
        + '<table class="screenshot-table">'
        f"<thead><tr>{headers}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
        + (f"<p>{escape(step.table.omission_note)}</p>" if step.table.omission_note else "")
    )


def _screenshot_cards(finding: Finding, *, for_image: bool = False) -> list[str]:
    """Build the raw screenshot-card HTML fragments actually captured for a finding.

    Returns an empty list when nothing was captured, without any placeholder text.
    """
    cards = []
    if finding.screenshot_steps:
        groups: list[list[ScreenshotStep]] = []
        for step in finding.screenshot_steps:
            if step.new_card or not groups:
                groups.append([])
            groups[-1].append(step)
        for group in groups:
            steps = "".join(
                '<div class="screenshot-step">'
                + (f'<p class="screenshot-summary">{escape(step.title)}</p>' if step.title else "")
                + '<pre class="screenshot-output'
                + ("" if step.wrap else " screenshot-output--nowrap")
                + f'">{_highlight_output(step)}</pre>'
                + _screenshot_table(step)
                + "</div>"
                for step in group
            )
            css_class = "screenshot-card"
            if any(step.wide for step in group):
                css_class += " screenshot-card--wide"
            if finding.id in {
                "LA-001", "ASREP-001", "ASREP-002", "KERB-001", "KERB-002",
                "SMB-001", "SMB-002", "SMB-003", "SMB-004",
                "LDAP-001", "LDAP-002", "LDAP-003", "LDAPINFO-001",
                "MAQ-001", "DNS-001", "NOPAC-001", "PRE2K-001", "COERCE-001", "TOMB-001",
                "ADCS-ESC1", "ADCS-ESC2", "ADCS-ESC3", "ADCS-ESC4",
                "ADCS-ESC6", "ADCS-ESC7", "ADCS-ESC8", "ADCS-ESC9",
                "ADCS-ESC10", "ADCS-ESC11", "ADCS-ESC13", "ADCS-ESC15",
                "ADCS-ESC16", "ADCS-ESC17",
                "PASS-001", "PASS-002", "SCRIPT-001",
                "DELEG-001", "DELEG-002", "DELEG-003", "DELEG-004",
                "PRIV-001", "PRIV-003", "PRIV-004", "PRIV-003-004", "PRIV-005",
            }:
                css_class += " screenshot-card--probe"
            width = next((step.width for step in group if step.width), None)
            if width:
                minimum = ";min-width:min-content" if for_image and any(
                    step.table for step in group
                ) else ""
                style = f' style="width:{width}px;max-width:none{minimum}"'
            elif for_image and any(not step.wrap or step.table for step in group):
                style = ' style="max-width:none"'
            elif any(not step.wrap or step.table for step in group):
                # Unwrapped output and tables must not be clamped by the card's
                # default max-width, but it still needs to stay within its
                # container (e.g. the full report's nested .finding/<details>
                # padding) rather than spilling past it; overflow-x:auto on
                # .screenshot-card lets a still-too-wide line scroll instead.
                style = ' style="max-width:100%"'
            else:
                style = ""
            cards.append(f'<section class="{css_class}"{style}>{steps}</section>')
    for evidence in finding.screenshot_evidence if not cards else []:
        field_parts = []
        for label, value in evidence.fields:
            emphasis = ' class="screenshot-emphasis"' if label == evidence.highlighted_field else ""
            field_parts.append(f"<dt>{escape(label)}</dt><dd{emphasis}>{escape(value)}</dd>")
        fields = "".join(field_parts)
        cards.append(
            '<section class="screenshot-card">'
            f'<p class="screenshot-summary">{escape(evidence.summary)}</p>'
            f'<dl class="screenshot-fields">{fields}</dl></section>'
        )
    return cards


def _screenshot_preview(finding: Finding) -> str:
    cards = _screenshot_cards(finding)
    if not cards:
        content = "<p>No screenshot-ready check output was captured for this finding.</p>"
        cards.append(
            '<section class="screenshot-card">'
            f'<p class="screenshot-summary">{escape(finding.title)}</p>'
            f"{content}</section>"
        )
    return (
        '<details class="screenshot-preview"><summary>Screenshot evidence</summary>'
        + "".join(cards)
        + "</details>"
    )


def screenshot_card_image_pages(finding: Finding) -> list[str]:
    """Return one standalone HTML document per captured screenshot card.

    Used to rasterize each "ss evidence" card to its own PNG (see
    ``reporting.screenshots``) rather than stacking every card for a finding
    into a single tall image. Returns an empty list when nothing was captured.
    """
    return [
        '<!doctype html><html><head><meta charset="utf-8"><style>'
        "body { margin: 0; background: #fff; } "
        "#capture { display: inline-block; } "
        f"{_SCREENSHOT_CSS}"
        f'</style></head><body><div id="capture">{card}</div></body></html>'
        for card in _screenshot_cards(finding, for_image=True)
    ]


def _inline_html(value: str, *, format_markup: bool = True) -> str:
    inline_pattern = re.compile(
        r"(?P<fence>`+)(?P<code>.*?)(?P=fence)|\*\*(?P<bold>[^*\n]+)\*\*"
        r"|\[(?P<link_text>[^\]\n]+)\]\((?P<url>https?://[^\s\x00-\x1f\x7f\\)]+)\)",
        re.IGNORECASE,
    )

    parts = []
    end = 0
    for match in inline_pattern.finditer(value):
        parts.append(escape(value[end:match.start()]))
        code = match.group("code")
        if match.group("url") is not None:
            parts.append(
                f'<a href="{escape(match.group("url"))}" target="_blank" '
                f'rel="noopener noreferrer">{escape(match.group("link_text"))}</a>'
            )
        elif not format_markup:
            parts.append(escape(match.group()))
        elif code is not None:
            if code.startswith(" ") and code.endswith(" "):
                code = code[1:-1]
            parts.append(f"<code>{escape(code)}</code>")
        else:
            parts.append(f"<strong>{escape(match.group('bold'))}</strong>")
        end = match.end()
    parts.append(escape(value[end:]))
    return "".join(parts)


def _text_blocks_html(text: str) -> str:
    blocks = []
    for paragraph in text.strip().split("\n\n"):
        lines = paragraph.splitlines()
        if lines and all(line.startswith("- ") for line in lines):
            blocks.append(
                "<ul>" + "".join(f"<li>{_inline_html(line[2:])}</li>" for line in lines) + "</ul>"
            )
        elif paragraph:
            blocks.append(f'<div class="text">{_inline_html(paragraph)}</div>')
    return "".join(blocks)


def _technical_details_html(text: str) -> str:
    return '<div class="technical-details">' + _text_blocks_html(text) + "</div>"


def _commentary_html(commentary: str) -> str:
    text = format_paragraphs(commentary)
    headings = list(re.finditer(r"(?m)^(#{3,4}) ([^\n]+)$", text))
    if not headings:
        return f'<div class="text">{_inline_html(text, format_markup=False)}</div>'
    parts = []
    introduction = text[:headings[0].start()].strip()
    if introduction:
        parts.append(f'<div class="text">{_inline_html(introduction, format_markup=False)}</div>')
    for index, heading in enumerate(headings):
        level = len(heading.group(1))
        title = heading.group(2)
        parts.append(f"<h{level}>{escape(title)}</h{level}>")
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        content = text[heading.end():end].strip()
        if content:
            parts.append(
                _technical_details_html(content) if title == "Technical details"
                else f'<div class="text">{_inline_html(content, format_markup=False)}</div>'
            )
    return "".join(parts)


def _render_finding(finding: Finding) -> str:
    sections = format_finding_sections(finding)
    details = []
    for label, markdown in sections.items():
        if label == "Commentary":
            body = (
                _commentary_html(format_commentary(finding))
                + (
                    f'<p><strong>Note</strong>: '
                    f'{escape(format_paragraphs(finding.commentary_note))}</p>'
                    if finding.commentary_note and not finding.commentary_note_after_evidence
                    else ""
                )
                + (
                    _assets_table(
                        finding.affected_assets,
                        include_introduction=finding.show_assets_introduction,
                    )
                    if finding.show_affected_assets and finding.affected_assets else ""
                )
                + (
                    (
                        f"<p>{escape(finding.commentary_excerpts_introduction)}</p>"
                        if finding.commentary_excerpts_introduction else ""
                    )
                    + "".join(
                        (
                            f'<p>{_inline_html(excerpt.introduction, format_markup=False)}</p>'
                            if excerpt.introduction else ""
                        )
                        + (
                            f'<pre class="commentary-excerpt"><code>'
                            f'{escape(excerpt.output)}</code></pre>'
                            if excerpt.output else ""
                        )
                        + (_evidence_table(excerpt.table) if excerpt.table else "")
                        for excerpt in finding.commentary_excerpts
                    )
                    if finding.commentary_excerpts
                    and (finding.show_evidence or finding.show_excerpts_when_evidence_hidden)
                    else ""
                )
                + (
                    _commentary_html(finding.commentary_after_excerpts)
                    if finding.commentary_after_excerpts else ""
                )
                + (
                    _evidence_body(finding)
                    if finding.evidence_in_commentary and finding.show_evidence
                    and (
                        finding.evidence or finding.evidence_table
                        or finding.additional_evidence_tables
                    ) else ""
                )
                + (
                    f'<p><strong>Note</strong>: '
                    f'{escape(format_paragraphs(finding.commentary_note))}</p>'
                    if finding.commentary_note and finding.commentary_note_after_evidence else ""
                )
                + (
                    "<h4>Technical details</h4>"
                    + _technical_details_html(format_paragraphs(finding.technical_details))
                    if finding.technical_details else ""
                )
            )
        elif label == "Evidence":
            body = _evidence_body(finding)
        else:
            body = (
                _text_blocks_html(format_paragraphs(finding.remediation))
                + _references_section(finding.references)
            )
        markdown = markdown.partition("\n\n")[2]
        details.append(
            f"<details><summary>{label}</summary>"
            + _copy_controls(markdown, label)
            + body
            + "</details>"
        )
    return (
        '<article class="finding">'
        f"<h2>{escape(finding.id)} - {escape(finding.title)}</h2>"
        + _copy_controls(format_findings([finding]), "finding")
        + _screenshot_preview(finding)
        + "".join(details)
        + "</article>"
    )


_SCREENSHOT_CSS = """
    .screenshot-card {
      background: #fff; color: #242424; border: 1.5px solid #000; padding: 28px 32px;
      box-sizing: border-box; width: fit-content; max-width: min(100%, 786px);
      margin: 1rem 0; font: 15px/1.5 system-ui, sans-serif; overflow-x: auto;
    }
    .screenshot-card.screenshot-card--wide { max-width: min(100%, 1100px); }
    .screenshot-card--probe {
      background: #f6f7f9; color: #1f2937; border: 1px solid #cbd5e1;
    }
    .screenshot-card--probe .screenshot-output {
      background: #fff; border: 1px solid #e2e8f0; border-radius: 4px; padding: 12px 14px;
    }
    .screenshot-card--probe .screenshot-proof { background: #fce8b2; }
    .screenshot-summary {
      display: inline-block; margin: 0 0 24px; padding: 5px 9px;
      background: #ffffcc; border: 1px solid #a52b26; color: #a52b26;
      font-weight: 650;
    }
    .screenshot-fields {
      display: grid; grid-template-columns: 90px minmax(0, 1fr);
      gap: 10px 16px; margin: 0;
    }
    .screenshot-fields dt { color: #666; }
    .screenshot-fields dd { margin: 0; overflow-wrap: anywhere; }
    .screenshot-emphasis { color: #a52b26; font-weight: 650; }
    .screenshot-card ul { margin-bottom: 0; }
    .screenshot-card li { white-space: pre-wrap; }
    .screenshot-step + .screenshot-step { margin-top: 24px; }
    .screenshot-output {
      margin: 0; white-space: pre-wrap; overflow-wrap: anywhere;
      font: 14px/1.5 ui-monospace, monospace;
    }
    .screenshot-output--nowrap { white-space: pre; overflow-wrap: normal; }
    .screenshot-table {
      border-collapse: collapse; margin-top: 16px; width: 100%;
      font: 14px/1.5 system-ui, sans-serif;
    }
    .screenshot-table th, .screenshot-table td {
      border: 1px solid #bbb; padding: 6px 10px; text-align: left;
      vertical-align: top; white-space: nowrap; overflow-wrap: normal;
    }
    .screenshot-table th { background: #f3f3f3; }
    .screenshot-proof {
      background: #fff2a8; color: inherit;
      -webkit-box-decoration-break: clone; box-decoration-break: clone;
    }
"""


def render_html(findings: list[Finding], incomplete: list[str] | None = None) -> str:
    """Render the complete report without external assets or network access."""
    content_parts = []
    for topic, group in group_findings(findings):
        if len(group) > 1:
            introduction = group_introduction(topic, group)
            remediation_introduction = group_remediation_introduction(topic, group)
            title = escape(group_title(topic))
            content_parts.append(
                '<section class="group-introduction">'
                f"<h2>{title} overview</h2>"
                + _copy_controls(introduction, f"{title} overview")
                + f'<div class="text">{escape(introduction)}</div>'
                + "<h3>Remediation introduction</h3>"
                + _copy_controls(remediation_introduction, f"{title} remediation introduction")
                + f'<div class="text">{escape(remediation_introduction)}</div></section>'
            )
        content_parts.extend(_render_finding(finding) for finding in group)
    content = "\n".join(content_parts) or '<p class="empty">No findings were generated.</p>'
    finding_label = count_form(len(findings), "finding", "findings")
    incomplete_section = (
        '<details class="incomplete">'
        f"<summary>Incomplete checks ({len(incomplete)} "
        f"{count_form(len(incomplete), 'entry', 'entries')})</summary>"
        "<p>Results do not cover the following checks or hosts:</p>"
        + _list_section("", incomplete)
        + "</details>"
        if incomplete else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AD-Kit Findings</title>
  <style>
    :root {{ font-family: system-ui, sans-serif; color: #172033; background: #f3f6fa; }}
    body {{ margin: 0; }}
    header {{
      padding: 2rem max(1rem, calc((100% - 1100px) / 2));
      background: #10233f; color: white;
    }}
    header h1 {{ margin: 0; }}
    main {{ max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }}
    input, button {{
      padding: .6rem; border: 1px solid #9aa8bb; border-radius: .35rem;
      background: white; color: inherit;
    }}
    input {{ width: min(100%, 30rem); box-sizing: border-box; }}
    button {{ cursor: pointer; }}
    .finding {{
      background: white; border: 1px solid #dce3ed; border-left: 5px solid #607d9d;
      border-radius: .6rem; margin: 1rem 0; padding: 1rem; overflow-wrap: anywhere;
    }}
    .group-introduction {{
      background: white; border: 1px solid #dce3ed; border-radius: .6rem;
      margin: 1rem 0; padding: 1rem; overflow-wrap: anywhere;
    }}
    .group-introduction h2 {{ margin-top: 0; }}
    .finding h2 {{ margin-top: 0; }}
    .finding h3, .finding h4 {{ margin-bottom: .4rem; }}
    .finding details {{
      margin: .75rem 0; padding: 1rem; border: 1px solid #dce3ed; border-radius: .6rem;
    }}
    .finding summary {{ cursor: pointer; font-weight: 650; }}
    {_SCREENSHOT_CSS}
    .copy-controls {{ margin: .75rem 0; }}
    .text {{ white-space: pre-wrap; line-height: 1.55; }}
    .commentary-excerpt {{
      background: #f3f5f8; padding: .8rem; border-radius: .35rem;
      white-space: pre-wrap; overflow-wrap: anywhere;
    }}
    .technical-details code {{ overflow-wrap: anywhere; }}
    .table-container {{ overflow-x: auto; margin-top: 1rem; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #dce3ed; padding: .5rem; text-align: left; }}
    .status, #count, footer {{ color: #53647b; }}
    .copy-buffer {{ position: fixed; left: -9999px; top: 0; }}
    .incomplete {{
      background: #fff3cd; border: 1px solid #d5a500; border-radius: .6rem;
      margin: 1rem 0; padding: 1rem; overflow-wrap: anywhere;
    }}
    .incomplete summary {{ cursor: pointer; font-weight: 650; }}
  </style>
</head>
<body>
  <header><h1>AD-Kit Findings</h1><p>Local assessment report</p></header>
  <main>
    <label for="search">Search findings</label>
    <input id="search" type="search" placeholder="Search findings">
    <p id="count" aria-live="polite">{len(findings)} {finding_label}</p>
    <div id="findings">{content}</div>
    <p id="no-matches" hidden>No findings match the search.</p>
    {incomplete_section}
    <footer>This report works offline and contains assessment data.</footer>
  </main>
  <script>
    const cards = [...document.querySelectorAll(".finding")];
    const introductions = [...document.querySelectorAll(".group-introduction")];
    const search = document.getElementById("search");
    search.addEventListener("input", () => {{
      const query = search.value.trim().toLowerCase();
      for (const introduction of introductions) introduction.hidden = Boolean(query);
      let visible = 0;
      for (const card of cards) {{
        card.hidden = !card.textContent.toLowerCase().includes(query);
        if (!card.hidden) visible++;
      }}
      const findingLabel = cards.length === 1 ? "finding" : "findings";
      document.getElementById("count").textContent =
        `${{visible}} of ${{cards.length}} ${{findingLabel}}`;
      document.getElementById("no-matches").hidden = visible > 0 || !cards.length;
    }});

    async function copyText(text) {{
      if (navigator.clipboard?.writeText && window.isSecureContext) {{
        await navigator.clipboard.writeText(text);
        return;
      }}
      const buffer = document.createElement("textarea");
      buffer.value = text;
      buffer.className = "copy-buffer";
      document.body.append(buffer);
      buffer.select();
      let copied;
      try {{
        copied = document.execCommand("copy");
      }} finally {{
        buffer.remove();
      }}
      if (!copied) throw new Error("Clipboard access is unavailable.");
    }}

    for (const controls of document.querySelectorAll(".copy-controls")) {{
      const button = controls.querySelector(".copy");
      const status = controls.querySelector(".status");
      button.addEventListener("click", async () => {{
        button.disabled = true;
        status.textContent = "Copying...";
        try {{
          await copyText(controls.querySelector(".copy-text").value);
          status.textContent = "Copied Markdown to clipboard.";
        }} catch {{
          status.textContent = "Copy failed. Select and copy the text manually.";
        }} finally {{
          button.disabled = false;
        }}
      }});
    }}
  </script>
</body>
</html>
"""


def write_report(
    findings: list[Finding], path: Path, incomplete: list[str] | None = None
) -> None:
    path.write_text(render_html(findings, incomplete), encoding="utf-8")
