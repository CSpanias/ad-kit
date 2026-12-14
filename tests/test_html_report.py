import json
from html.parser import HTMLParser

import pytest
from typer.testing import CliRunner

from ad_kit import cli
from ad_kit.cli import app
from ad_kit.commands import check
from ad_kit.core.checks import ANSI_ESCAPE_PATTERN
from ad_kit.core.finding import (
    CommentaryExcerpt,
    EvidenceTable,
    Finding,
    ScreenshotEvidence,
    ScreenshotStep,
)
from ad_kit.core.findings import load_finding, load_finding_definition
from ad_kit.reporting import html, introductions, markdown, results
from ad_kit.reporting import json as json_report


@pytest.fixture(autouse=True)
def skip_scp_prompt(monkeypatch):
    monkeypatch.setattr(cli, "_offer_scp_retrieval", lambda: None)


def test_commentary_excerpts_are_escaped_and_preserved_across_exports():
    finding = Finding("TEST-001", "Test", "The operator performed a check.", "")
    finding.commentary_excerpts_introduction = "The result was:"
    finding.commentary_excerpts = [CommentaryExcerpt("", "<host>\n```\nvalue")]
    finding.evidence_in_commentary = True
    finding.evidence = ["The result was recorded."]
    finding.commentary_note = "A limitation."
    finding.commentary_note_after_evidence = True

    commentary = markdown.format_finding_sections(finding)["Commentary"]
    assert "````\n<host>\n```\nvalue\n````" in commentary
    assert commentary.index("````") < commentary.index("1. The result")
    assert json_report.integration_finding(finding)["description"].find("````") != -1
    report = html.render_html([finding])
    assert '<pre class="commentary-excerpt"><code>&lt;host&gt;\n```\nvalue</code></pre>' in report
    assert report.index('commentary-excerpt"><code>') < report.index(
        "<li>The result was recorded.</li>"
    )

    finding.show_evidence = False
    assert "````" not in markdown.format_finding_sections(finding)["Commentary"]
    assert "&lt;host&gt;\n```" not in html.render_html([finding])
    assert "````" not in json_report.integration_finding(finding)["description"]


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.copy_texts = []
        self.links = []
        self.sections = []
        self._in_copy_text = False
        self._in_summary = False
        self._in_h3 = False
        self._in_screenshot = False

    def handle_starttag(self, tag, attrs):
        if tag == "details" and ("class", "screenshot-preview") in attrs:
            self._in_screenshot = True
            return
        if self._in_screenshot:
            return
        if tag == "details":
            self.sections.append({"title": "", "headings": []})
        if tag == "summary":
            self._in_summary = True
        if tag == "h3" and self.sections:
            self._in_h3 = True
        if tag == "textarea" and ("class", "copy-text") in attrs:
            self._in_copy_text = True
            self.copy_texts.append("")
        if tag == "a":
            self.links.append(dict(attrs))

    def handle_endtag(self, tag):
        if self._in_screenshot:
            if tag == "details":
                self._in_screenshot = False
            return
        if tag == "textarea":
            self._in_copy_text = False
        if tag == "summary":
            self._in_summary = False
        if tag == "h3":
            self._in_h3 = False

    def handle_data(self, data):
        if self._in_screenshot:
            return
        if self._in_copy_text:
            self.copy_texts[-1] += data
        if self._in_summary:
            self.sections[-1]["title"] += data
        if self._in_h3:
            self.sections[-1]["headings"].append(data)


def test_screenshot_cards_render_structured_evidence_and_escape_values():
    finding = Finding(
        "SCRIPT-001", "Logon script", "", "",
        screenshot_evidence=[
            ScreenshotEvidence(
                "Standard User can modify a logon script",
                [("User", "<alice>"), ("Script", r"\\dc\share\test.cmd"),
                 ("Access", "Write or append permitted")],
                highlighted_field="Access",
            ),
            ScreenshotEvidence("Writable", [("User", "bob")]),
        ],
    )
    report = html.render_html([finding])
    assert report.count('class="screenshot-card"') == 2
    assert "User logon script write access" not in report
    assert "<dt>User</dt><dd>&lt;alice&gt;</dd>" in report
    assert r"\\dc\share\test.cmd" in report
    assert '<dt>Access</dt><dd class="screenshot-emphasis">Write or append permitted</dd>' in report
    assert "border: 1.5px solid #000" in report
    assert "background: #ffffcc; border: 1px solid #a52b26" in report


def test_remediation_renders_bullets_and_preserves_copyable_markdown():
    finding = Finding(
        "TEST-001", "Test", "", "Review settings:\n\n- Set `<attribute>` to zero.\n"
        "- Verify the result.",
    )
    report = html.render_html([finding])
    assert '<div class="text">Review settings:</div>' in report
    assert "<ul><li>Set <code>&lt;attribute&gt;</code> to zero.</li>" in report
    assert "<li>Verify the result.</li></ul>" in report
    parser = ReportParser()
    parser.feed(report)
    assert "Review settings:\n\n- Set `<attribute>` to zero.\n- Verify the result." in (
        parser.copy_texts
    )


def test_screenshot_step_marks_only_proof_lines_and_escapes_them():
    finding = Finding("T-001", "T", "", "")
    finding.screenshot_steps.append(ScreenshotStep(
        "", "Target: dc\nResponse: <bind> succeeded\nChannel binding result: Never",
        (r"^Response: .* succeeded",),
    ))

    preview = html._screenshot_preview(finding)

    assert '<mark class="screenshot-proof">Response: &lt;bind&gt; succeeded</mark>' in preview
    assert preview.count("<mark") == 1


def test_screenshot_table_escapes_and_highlights_rows_in_image_pages():
    finding = Finding("T-001", "T", "", "", screenshot_steps=[
        ScreenshotStep(
            "Policy", "Target: dc",
            table=EvidenceTable("", ("Setting", "Value"), [("<setting>", "<value>&")]),
            highlighted_rows=(0,),
        ),
    ])

    page = html.screenshot_card_image_pages(finding)[0]
    assert "<th>Setting</th><th>Value</th>" in page
    assert '<mark class="screenshot-proof">&lt;value&gt;&amp;</mark>' in page


@pytest.mark.parametrize("wrap", [True, False])
def test_screenshot_table_expands_only_in_image_capture(wrap):
    finding = Finding("T-001", "T", "", "", screenshot_steps=[
        ScreenshotStep(
            "Policy", wrap=wrap,
            table=EvidenceTable("", ("Field", "Value"), [("Response", "long response")]),
        ),
    ])
    preview = html._screenshot_preview(finding)
    page = html.screenshot_card_image_pages(finding)[0]
    assert 'class="screenshot-table"' in preview
    assert 'style="max-width:100%"' in preview
    assert 'style="max-width:none"' in page
    assert "white-space: nowrap; overflow-wrap: normal;" in page


def test_fixed_width_screenshot_table_can_expand_in_image_capture():
    finding = Finding("T-001", "T", "", "", screenshot_steps=[
        ScreenshotStep("Policy", width=900, table=EvidenceTable("", ("Field",), [("Value",)])),
    ])
    preview = html._screenshot_preview(finding)
    page = html.screenshot_card_image_pages(finding)[0]
    assert 'style="width:900px;max-width:none"' in preview
    assert 'style="width:900px;max-width:none;min-width:min-content"' in page


def test_unwrapped_screenshot_expands_only_in_image_capture():
    finding = Finding("T-001", "T", "", "", screenshot_steps=[
        ScreenshotStep("Command", "long command", wrap=False),
    ])
    assert 'style="max-width:100%"' in html._screenshot_preview(finding)
    assert 'style="max-width:none"' in html.screenshot_card_image_pages(finding)[0]


def test_screenshot_highlight_marks_only_named_part_of_line():
    finding = Finding("T-001", "T", "", "")
    finding.screenshot_steps.append(ScreenshotStep(
        "", "Filter: (a=1)(b=<2>)", (r"(?P<hl>\(b=<2>\))",),
    ))

    assert (
        'Filter: (a=1)<mark class="screenshot-proof">(b=&lt;2&gt;)</mark>'
        in html._screenshot_preview(finding)
    )


def test_screenshot_highlight_can_depend_on_previous_line():
    finding = Finding("T-001", "T", "", "")
    finding.screenshot_steps.append(ScreenshotStep(
        "", "a\nResponse: ok\nb\nResponse: ok", (r"(?<=a\n)Response: ok",),
    ))

    assert html._screenshot_preview(finding).count("<mark") == 1

def test_screenshot_cards_do_not_substitute_report_prose_for_missing_output():
    finding = Finding(
        "TEST-001", "Example <finding>", "", "",
        evidence=["Evidence <one>"],
        evidence_table=EvidenceTable("Affected shares:", ("Host", "Share"), [("dc", "x&y")]),
        affected_assets=["dc1"],
        show_evidence=False,
    )
    preview = html.render_html([finding]).split('<details class="screenshot-preview">')[1]
    preview = preview.split("</details>")[0]
    assert "Example &lt;finding&gt;" in preview
    assert "No screenshot-ready check output was captured" in preview
    assert "Evidence &lt;one&gt;" not in preview
    assert "<th>Host</th>" not in preview
    assert "dc1" not in preview


def test_screenshot_steps_share_one_card_and_escape_output():
    finding = Finding(
        "TEST-002", "Example", "", "", evidence=["Report prose"],
        screenshot_steps=[
            ScreenshotStep("1. Find <accounts>", "Target: dc\n  <account>&"),
            ScreenshotStep("2. Validate", "Bind failed"),
        ],
    )
    report = html.render_html([finding])
    preview = report.split('<details class="screenshot-preview">')[1].split("</details>")[0]
    assert preview.count('class="screenshot-card"') == 1
    assert "1. Find &lt;accounts&gt;" in preview
    assert "Target: dc\n  &lt;account&gt;&amp;" in preview
    assert preview.index("1. Find") < preview.index("2. Validate") < preview.index("Bind failed")
    assert "Report prose" not in preview


def test_screenshot_cards_omit_introductions_but_report_evidence_keeps_them():
    finding = Finding(
        "TEST-001", "Share access", "", "",
        evidence_introduction="Evidence introduction.",
        evidence_table=EvidenceTable("The following shares had access:", ("Share",), [("Data",)]),
    )
    report = html.render_html([finding])
    preview = report.split('<details class="screenshot-preview">')[1].split("</details>")[0]
    evidence = report.split("<summary>Evidence</summary>")[1].split("</details>")[0]
    assert "Evidence introduction." not in preview
    assert "The following shares had access:" not in preview
    assert "<td>Data</td>" not in preview
    assert "<p>Evidence introduction.</p>" in evidence
    assert "<p>The following shares had access:</p>" in evidence


def test_html_contains_complete_copyable_findings_and_escapes_data():
    finding = Finding(
        id="TEST-001",
        title='<script>alert("title")</script>',
        commentary="First line\ncontinues.\n\nSecond paragraph.",
        remediation="Fix <issue> & retry.",
        evidence=["Evidence </textarea><script>alert(1)</script>"],
        affected_assets=["host <one>"],
        references=["https://example.com/?a=1&b=2"],
    )

    report = html.render_html([finding])
    parser = ReportParser()
    parser.feed(report)

    assert parser.copy_texts == [
        markdown.format_findings([finding]),
        "First line continues.\n\nSecond paragraph.\n\n"
        "The following assets were identified:\n\n"
        "- host &lt;one&gt;",
        "1. Evidence </textarea><script>alert(1)</script>",
        "Fix <issue> & retry.\n\n### References\n\n"
        "- [https://example.com/?a=1&b=2](https://example.com/?a=1&b=2)",
    ]
    assert [(s["title"], s["headings"]) for s in parser.sections] == [
        ("Commentary", []),
        ("Evidence", []),
        ("Remediation", ["References"]),
    ]
    assert parser.copy_texts[0].index("The following assets were identified") < (
        parser.copy_texts[0].index("Evidence")
    )
    assert parser.copy_texts[0].index("Remediation") < parser.copy_texts[0].index("References")
    assert "### Commentary\n\nFirst line continues." in parser.copy_texts[0]
    assert "### Evidence\n\n1. Evidence " in parser.copy_texts[0]
    assert "### Remediation\n\nFix <issue> & retry." in parser.copy_texts[0]
    assert "- [https://example.com/?a=1&b=2](https://example.com/?a=1&b=2)" in parser.copy_texts[0]
    assert "<script>alert" not in report
    assert "&lt;script&gt;" in report
    assert "host &lt;one&gt;" in report
    assert "https://example.com/?a=1&amp;b=2" in report
    assert parser.links == [{
        "href": "https://example.com/?a=1&b=2",
        "target": "_blank",
        "rel": "noopener noreferrer",
    }]


def test_technical_details_render_lists_and_preserve_copyable_markdown():
    commentary = (
        "Summary.\n\n#### Technical details\n\n"
        "The queries targeted `dc`.\n\n"
        "**Default domain policy** (authenticated as `user`):\n\n"
        "- Filter: `(name=<script>&x)`\n"
        "- Returned: `` value=a`b ``"
    )
    finding = Finding("TEST-001", "Title", commentary, "")
    report = html.render_html([finding])
    parser = ReportParser()
    parser.feed(report)

    assert "<h4>Technical details</h4>" in report
    assert "<strong>Default domain policy</strong> (authenticated as <code>user</code>):" in report
    assert "<li>Filter: <code>(name=&lt;script&gt;&amp;x)</code></li>" in report
    assert "<li>Returned: <code>value=a`b</code></li>" in report
    assert "<script>&x" not in report
    assert parser.copy_texts[1] == commentary
    assert json_report.integration_finding(finding)["description"] == commentary


def test_technical_details_follow_commentary_evidence_in_all_exports():
    finding = Finding(
        "TEST-001", "Title", "Summary.", "",
        evidence=["Evidence."],
        evidence_in_commentary=True,
        show_evidence_heading=False,
        technical_details="**Query**:\n\n- Filter: `(name=user)`",
    )
    report = html.render_html([finding])
    parser = ReportParser()
    parser.feed(report)
    expected = (
        "Summary.\n\n1. Evidence.\n\n#### Technical details\n\n"
        "**Query**:\n\n- Filter: `(name=user)`"
    )

    assert parser.copy_texts[1] == expected
    assert json_report.integration_finding(finding)["description"] == expected
    assert "#### Technical details\n\n" in markdown.format_findings([finding])
    assert report.index("<li>Evidence.</li>") < report.index("<h4>Technical details</h4>")
    assert "<li>Filter: <code>(name=user)</code></li>" in report


def test_technical_details_links_are_safe_and_preserve_inline_code():
    finding = Finding(
        "TEST-001", "Title", "Summary.", "",
        technical_details=(
            '- [<label>](https://example.com/?q="quoted"&x=1)\n'
            '- [unsafe](javascript:alert)\n'
            '- `[literal](https://example.com/)`'
        ),
    )
    report = html.render_html([finding])
    assert (
        '<a href="https://example.com/?q=&quot;quoted&quot;&amp;x=1" target="_blank" '
        'rel="noopener noreferrer">&lt;label&gt;</a>'
    ) in report
    assert '<a href="javascript:' not in report
    assert "<code>[literal](https://example.com/)</code>" in report


def test_commentary_links_are_safe_and_preserve_copyable_markdown():
    commentary = (
        'Used [<script name>](https://example.com/?q="quoted"&x=1) as `tester`.\n\n'
        '### Method\n\n'
        '[source](https://example.com/source) and [unsafe](javascript:alert). '
        '`[literal](https://example.com/literal)`'
    )
    finding = Finding("TEST-001", "Title", commentary, "")
    report = html.render_html([finding])
    parser = ReportParser()
    parser.feed(report)
    assert (
        '<a href="https://example.com/?q=&quot;quoted&quot;&amp;x=1" target="_blank" '
        'rel="noopener noreferrer">&lt;script name&gt;</a>'
    ) in report
    assert '<a href="https://example.com/source"' in report
    assert '<a href="javascript:' not in report
    assert '<a href="https://example.com/literal"' not in report
    assert "`tester`" in report
    assert parser.copy_texts[1] == commentary


@pytest.mark.parametrize(("category", "finding_id", "script"), [
    ("kerberoast", "KERB-002", "GetUserSPNs.py"),
    ("asreproast", "ASREP-002", "GetNPUsers.py"),
])
def test_privileged_roasting_commentary_links_the_script_and_reads_independently(
    category, finding_id, script,
):
    from ad_kit.core.findings import format_counted_commentary

    finding = load_finding(category, finding_id)
    format_counted_commentary(finding, 2, "account", "accounts", operator="tester")
    commentary = " ".join(finding.commentary.split())
    report = html.render_html([finding])
    url = f"https://github.com/fortra/impacket/blob/master/examples/{script}"
    assert f"`{script}` ([source]({url}))" in commentary
    assert (
        f'`{script}` (<a href="{url}" target="_blank" '
        'rel="noopener noreferrer">source</a>)'
    ) in report
    assert "also identified" not in commentary
    assert not finding.remediation.startswith("In addition")
    if category == "asreproast":
        assert commentary.count("Authentication Service Response") == 1
        assert "potential impact of AS-REP roasting increases:" in commentary


@pytest.mark.parametrize(("category", "finding_id", "tool"), [
    ("smb", "SMB-001", "SMBConnection"),
    ("smb", "SMB-002", "SMBConnection"),
    ("smb", "SMB-003", "SMBConnection"),
    ("smb", "SMB-004", "SMBConnection"),
    ("ldap", "LDAP-001", "LDAPConnection"),
    ("ldap", "LDAP-002", "LDAPConnection"),
    ("ldap", "LDAP-003", "LDAPConnection"),
    ("ldap_info", "LDAPINFO-001", "LDAPConnection"),
    ("nopac", "NOPAC-001", "getKerberosTGT"),
    ("privileged_excessive", "PRIV-001", "LDAPConnection"),
    ("privileged_excessive", "PRIV-003", "LDAPConnection"),
    ("privileged_excessive", "PRIV-004", "LDAPConnection"),
    ("privileged_excessive", "PRIV-005", "dacledit.py"),
])
def test_probe_method_context_and_references_render_as_links(category, finding_id, tool):
    finding = load_finding(category, finding_id)
    presentation = {}
    builtin = finding_id in {"PRIV-003", "PRIV-004"}
    if builtin:
        definition = load_finding_definition("privileged_excessive", "PRIV-004")
        presentation = {
            "account_context": definition["account_context"],
            "account_method": definition["account_method"].format(
                operator="tester", account_status="the account `Guest` (RID 501)",
            ),
        }
    finding.commentary = finding.commentary.format(
        count="one", subject="system", dc_summary="",
        affected_systems="one system",
        operator="`tester`" if category == "ldap_info" else "tester",
        share_description="one share",
        authentication_outcome="Machine authentication was not attempted.",
        cleanup_description="The account was removed using the standard user account.",
        **presentation,
    )
    paragraphs = finding.commentary.strip().split("\n\n")
    assert len(paragraphs) >= 3
    method_index = len(paragraphs) - 1
    assert "The operator" in paragraphs[method_index]
    assert all(
        "The operator" not in paragraph
        for index, paragraph in enumerate(paragraphs) if index != method_index
    )
    assert "The check" not in finding.commentary + finding.commentary_note
    if finding_id == "SMB-001":
        assert paragraphs[0].index("is widely used") < paragraphs[0].index("signing")
    report = html.render_html([finding])
    path = {
        "SMBConnection": "impacket/smbconnection.py",
        "LDAPConnection": "impacket/ldap/ldap.py",
        "getKerberosTGT": "impacket/krb5/kerberosv5.py",
        "dacledit.py": "examples/dacledit.py",
    }[tool]
    url = f"https://github.com/fortra/impacket/blob/master/{path}"
    assert (
        f'`{tool}` (<a href="{url}" target="_blank" '
        'rel="noopener noreferrer">source</a>)'
    ) in report
    parser = ReportParser()
    parser.feed(report)
    for ref in finding.references:
        parsed = markdown.parse_reference_link(ref)
        assert parsed is not None
        label, target = parsed
        assert " - " in label
        assert any(link.get("href") == target for link in parser.links)
    assert "Technical details" not in finding.commentary
    if category == "privileged_excessive" or finding_id in {
        "SMB-004", "LDAPINFO-001", "MAQ-001", "DNS-001", "NOPAC-001",
    }:
        assert "authenticated as `tester` (standard user)" in finding.commentary
    else:
        assert "standard user" not in finding.commentary.casefold()


@pytest.mark.parametrize(("category", "finding_id"), [
    ("pre2k", "PRE2K-001"),
    ("coercion", "COERCE-001"),
    ("tombstone", "TOMB-001"),
    ("adcs", "ADCS-ESC1"),
    ("adcs", "ADCS-ESC2"),
    ("adcs", "ADCS-ESC3"),
    ("adcs", "ADCS-ESC4"),
    ("adcs", "ADCS-ESC6"),
    ("adcs", "ADCS-ESC7"),
    ("adcs", "ADCS-ESC8"),
    ("adcs", "ADCS-ESC9"),
    ("adcs", "ADCS-ESC10"),
    ("adcs", "ADCS-ESC11"),
    ("adcs", "ADCS-ESC13"),
    ("adcs", "ADCS-ESC15"),
    ("adcs", "ADCS-ESC16"),
    ("adcs", "ADCS-ESC17"),
    ("password_policy", "PASS-002"),
    ("scriptpath", "SCRIPT-001"),
])
def test_remaining_findings_have_operator_method_notes_and_action_bullets(category, finding_id):
    finding = load_finding(category, finding_id)
    finding.commentary = finding.commentary.format(
        operator="`tester`" if finding_id in {"TOMB-001", "PASS-001"} else "tester",
        count="one", subject="template",
        successful_count="one", successful_subject="account",
        writable_count="one", writable_subject="assignment",
        affected_objects="the certificate template `TestTemplate`",
        dc_summary="The `DC1` DC returned one deleted object.",
    )
    paragraphs = finding.commentary.strip().split("\n\n")
    assert "The operator" not in paragraphs[0]
    assert finding.commentary.count("The operator authenticated") == 1
    assert "authenticated as `tester` (standard user)" in finding.commentary
    assert bool(finding.commentary_note) == (finding_id != "PRE2K-001")
    assert "\n\n- " in finding.remediation
    assert "the following actions are recommended" not in finding.remediation
    assert all(markdown.parse_reference_link(reference) for reference in finding.references)
    report = html.render_html([finding])
    assert 'href="https://github.com/' in report
    assert "{operator}" not in report


def test_html_evidence_copy_retains_table_and_list_without_heading():
    finding = Finding(
        "TEST-002", "Evidence", "", "",
        evidence=["Additional evidence."],
        evidence_table=EvidenceTable(
            "Detected methods:", ("Host", "Methods"), [("DC|1", "PetitPotam")]
        ),
    )
    parser = ReportParser()
    parser.feed(html.render_html([finding]))

    assert "### Evidence\n\nDetected methods:" in parser.copy_texts[0]
    assert parser.copy_texts[1] == (
        "Detected methods:\n\n| Host | Methods |\n| --- | --- |\n"
        "| DC\\|1 | PetitPotam |\n\n1. Additional evidence."
    )


def test_single_column_evidence_renders_as_list_with_limit_and_escaping():
    finding = Finding(
        "TEST-002", "Evidence", "Description.", "",
        evidence_table=EvidenceTable(
            "Accounts:", ("Account",),
            [("first_*",), ("second <&>",), ("third",)],
            display_limit=2, omission_note="+1 more account not shown.",
        ),
        evidence_in_commentary=True,
    )
    report = html.render_html([finding])
    parser = ReportParser()
    parser.feed(report)

    assert "<ul><li>first_*</li><li>second &lt;&amp;&gt;</li></ul>" in report
    assert "<th>Account</th>" not in report
    assert "<li>third</li>" not in report
    expected = (
        "Description.\n\nAccounts:\n\n- first\\_\\*\n- second &lt;&amp;&gt;\n\n"
        "**Note:** +1 more account not shown."
    )
    assert parser.copy_texts[1] == expected
    assert json_report.integration_finding(finding)["description"] == expected
    assert finding.evidence_table.rows[-1] == ("third",)


def test_affected_assets_use_lists_in_html_markdown_and_integration():
    finding = Finding(
        "LDAP-001", "LDAP", "Affected controllers:", "", affected_assets=["DC1", "DC2"],
        show_assets_introduction=False,
    )
    report = html.render_html([finding])
    parser = ReportParser()
    parser.feed(report)
    expected = "Affected controllers:\n\n- DC1\n- DC2"

    assert "<ul><li>DC1</li><li>DC2</li></ul>" in report
    assert "<th>Asset</th>" not in report
    assert parser.copy_texts[1] == expected
    assert json_report.integration_finding(finding)["description"] == expected


def test_evidence_inside_commentary_is_copyable_and_exported():
    finding = Finding(
        "TEST-003", "Evidence", "Description.", "Fix.", evidence=["Created and removed."],
        evidence_in_commentary=True,
    )
    parser = ReportParser()
    parser.feed(html.render_html([finding]))

    assert [(s["title"], s["headings"]) for s in parser.sections] == [
        ("Commentary", []), ("Remediation", []),
    ]
    assert parser.copy_texts[1] == "Description.\n\n1. Created and removed."
    assert markdown.format_findings([finding]).count("Description.\n\n1. Created and removed.") == 1
    json_report.reset()
    json_report.collect([finding])
    assert json_report.get_findings()[0]["description"] == parser.copy_texts[1]
    json_report.reset()


def test_html_references_only_link_http_urls_and_escape_attributes():
    references = [
        'https://example.com/?q="quoted"&x=1',
        "http://example.org/path",
        "javascript:alert(1)",
        "https://example.com/\nunsafe",
    ]
    finding = Finding("TEST-002", "References", "", "", references=references)
    parser = ReportParser()
    report = html.render_html([finding])
    parser.feed(report)

    assert [link["href"] for link in parser.links] == references[:2]
    assert all(link["target"] == "_blank" for link in parser.links)
    assert "javascript:alert(1)" in report
    assert parser.copy_texts == [
        markdown.format_findings([finding]),
        "### References\n\n"
        + "\n".join(f"- [{reference}]({reference})" for reference in references),
    ]


def test_html_renders_labeled_markdown_references():
    reference = (
        "[Microsoft - Local Accounts]"
        "(https://learn.microsoft.com/en-us/windows/security/identity-protection/"
        "access-control/local-accounts)"
    )
    finding = Finding("TEST-003", "References", "", "", references=[reference])
    parser = ReportParser()
    report = html.render_html([finding])
    parser.feed(report)

    assert [link["href"] for link in parser.links] == [
        "https://learn.microsoft.com/en-us/windows/security/identity-protection/"
        "access-control/local-accounts"
    ]
    assert "<a href=" in report and ">Microsoft - Local Accounts</a>" in report
    assert reference in parser.copy_texts[0]
    assert f"- {reference}" in parser.copy_texts[1]


def test_html_sections_handle_missing_text_and_multiple_findings():
    first = Finding("ONE", "First", "", "", affected_assets=["asset"])
    second = Finding("TWO", "Second", "Other commentary", "Other fix")
    parser = ReportParser()
    parser.feed(html.render_html([first, second]))

    assert [s["title"] for s in parser.sections] == ["Commentary", "Commentary", "Remediation"]
    assert parser.copy_texts == [
        markdown.format_findings([first]),
        "The following assets were identified:\n\n"
        "- asset",
        markdown.format_findings([second]),
        "Other commentary",
        "Other fix",
    ]


def test_group_introductions_are_copyable_and_describe_only_present_findings():
    findings = [
        load_finding("smb", "SMB-001"),
        load_finding("ldap", "LDAP-003"),
        load_finding("smb", "SMB-004"),
        load_finding("ldap", "LDAP-001"),
    ]
    report = html.render_html(findings)
    parser = ReportParser()
    parser.feed(report)
    smb_intro = parser.copy_texts[0]
    ldap_intro = next(text for text in parser.copy_texts if text.startswith(
        "The assessment identified multiple Lightweight Directory Access Protocol (LDAP) "
        "security observations"
    ))

    assert "Server Message Block (SMB) security" in smb_intro
    assert "systems not requiring SMB signing" in smb_intro
    assert "write-related permissions reported for a standard user" in smb_intro
    assert "effective file-write access" in smb_intro
    assert "SMBv1" not in smb_intro and "enumeration" not in smb_intro
    assert "anonymous LDAP binds" in ldap_intro
    assert "directory enumeration where separately permitted" in ldap_intro
    assert "channel binding" not in ldap_intro
    smb_remediation = parser.copy_texts[1]
    assert "Server Message Block (SMB)" in smb_remediation
    assert "require SMB signing" in smb_remediation
    assert "review and restrict share permissions" in smb_remediation
    assert "SMBv1" not in smb_remediation and "Guest" not in smb_remediation
    ldap_remediation = next(text for text in parser.copy_texts if text.startswith(
        "To address the identified Lightweight Directory Access Protocol (LDAP)"
    ))
    assert "review anonymous LDAP binds and directory access" in ldap_remediation
    assert "enforce LDAP signing" in ldap_remediation
    assert "channel binding" not in ldap_remediation
    for finding in findings:
        assert markdown.format_findings([finding]) in parser.copy_texts
        remediation = markdown.format_finding_sections(finding)["Remediation"]
        assert remediation.partition("\n\n")[2] in parser.copy_texts
    assert "<h3>Remediation introduction</h3>" in report
    smb_heading = "Server Message Block (SMB) overview"
    ldap_heading = "Lightweight Directory Access Protocol (LDAP) overview"
    assert report.index(smb_heading) < report.index("SMB-001") < report.index("SMB-004")
    assert report.index("SMB-004") < report.index(ldap_heading)
    assert report.index(ldap_heading) < report.index("LDAP-003") < report.index("LDAP-001")
    assert 'introduction.hidden = Boolean(query)' in report


@pytest.mark.parametrize("ids", [
    ["LDAP-001", "LDAP-002"],
    ["LDAP-001", "LDAP-002", "LDAP-003"],
    ["LDAP-002", "LDAP-003", "LDAP-001"],
])
def test_ldap_overview_combines_signing_and_channel_binding(ids):
    findings = [load_finding("ldap", finding_id) for finding_id in ids]
    intro = introductions.group_introduction("LDAP", findings)
    remediation = introductions.group_remediation_introduction("LDAP", findings)
    assert intro.count("LDAP signing and channel binding not being enforced") == 1
    assert intro.count("not being enforced") == 1
    assert intro.count("authentication relay") == 1
    assert remediation.count("enforce LDAP signing and channel binding") == 1
    assert ("anonymous LDAP binds" in intro) == ("LDAP-003" in ids)
    assert ("review anonymous LDAP binds and directory access" in remediation) == (
        "LDAP-003" in ids
    )
    if "LDAP-003" in ids:
        assert " as well as " in intro


@pytest.mark.parametrize("control", ["LDAP-001", "LDAP-002"])
def test_ldap_overview_does_not_invent_missing_control(control):
    findings = [load_finding("ldap", control), load_finding("ldap", "LDAP-003")]
    intro = introductions.group_introduction("LDAP", findings)
    remediation = introductions.group_remediation_introduction("LDAP", findings)
    missing = "channel binding" if control == "LDAP-001" else "LDAP signing"
    assert missing not in intro and missing not in remediation
    assert "anonymous LDAP binds" in intro


def test_group_introduction_omitted_for_single_findings_and_escapes_unknown_titles():
    first = Finding("CUSTOM-001", "<untrusted>", "", "")
    second = Finding("CUSTOM-002", "Another", "", "")
    assert 'class="group-introduction"' not in html.render_html([first])
    report = html.render_html([first, second])
    parser = ReportParser()
    parser.feed(report)
    assert "the finding '<untrusted>'" in parser.copy_texts[0]
    assert "&lt;untrusted&gt;" in report
    assert "<untrusted>" not in report


def test_smb_introduction_covers_all_observed_findings_without_assuming_dc_scope():
    findings = [load_finding("smb", f"SMB-00{index}") for index in range(1, 5)]
    intro = introductions.group_introduction("SMB", findings)
    assert "systems not requiring SMB signing" in intro
    assert "systems supporting SMB version one (SMBv1)" in intro
    assert "empty-credential SMB enumeration" in intro
    assert "write-related permissions reported for a standard user" in intro
    assert "authentication capture and relay where effective file-write access exists" in intro
    assert "domain controllers" not in intro.lower()
    assert "widespread" not in intro


@pytest.mark.parametrize("prefix", ["ASREP", "KERB"])
def test_fold_roast_findings_keeps_privileged_screenshot_and_all_account_list(prefix):
    base = Finding(
        f"{prefix}-001", "Base", "", "",
        evidence_table=EvidenceTable("", ("Account",), [("alice",), ("bob",)]),
        screenshot_steps=[ScreenshotStep("base")], technical_details="base details",
    )
    variant = Finding(
        f"{prefix}-002", "Privileged", "", "",
        evidence_table=EvidenceTable("", ("Account", "Group"), [("alice", "Domain Admins")]),
        screenshot_steps=[ScreenshotStep("privileged")], technical_details="privileged details",
    )
    merged = results._fold_base_findings([base, variant])
    assert len(merged) == 1
    assert merged[0].evidence_table.list_items() == ["alice (Domain Admins)", "bob"]
    assert [step.title for step in merged[0].screenshot_steps] == ["privileged"]
    assert merged[0].technical_details == "privileged details"
    assert "<li>alice (Domain Admins)</li>" in html._evidence_table(merged[0].evidence_table)


@pytest.mark.parametrize(("category", "ids", "expanded"), [
    ("smb", ["SMB-002", "SMB-003"], "Server Message Block (SMB)"),
    ("ldap", ["LDAP-002", "LDAP-003"], "Lightweight Directory Access Protocol (LDAP)"),
    ("asreproast", ["ASREP-001", "ASREP-002"], "Authentication Service Response (AS-REP)"),
    ("adcs", ["ADCS-ESC1", "ADCS-ESC8"], "Active Directory Certificate Services (AD CS)"),
])
def test_group_headings_and_copyable_introductions_expand_abbreviations(category, ids, expanded):
    findings = [load_finding(category, finding_id) for finding_id in ids]
    report = html.render_html(findings)
    parser = ReportParser()
    parser.feed(report)
    assert f"<h2>{expanded} " in report
    assert expanded in parser.copy_texts[0]
    assert expanded in parser.copy_texts[1]


@pytest.mark.parametrize(("category", "ids"), [
    ("smb", ["SMB-001", "SMB-002", "SMB-003", "SMB-004"]),
    ("ldap", ["LDAP-001", "LDAP-002", "LDAP-003"]),
    ("password_policy", ["PASS-001", "PASS-002"]),
    ("asreproast", ["ASREP-001", "ASREP-002"]),
    ("kerberoast", ["KERB-001", "KERB-002"]),
    ("delegations", ["DELEG-001", "DELEG-002", "DELEG-003", "DELEG-004"]),
    ("adcs", ["ADCS-ESC1", "ADCS-ESC8", "ADCS-ESC15"]),
    ("privileged_excessive", ["PRIV-001", "PRIV-003", "PRIV-004", "PRIV-005"]),
    ("local_admin", ["LA-001", "LA-002"]),
])
def test_supported_multi_finding_topics_have_specific_introductions(category, ids):
    findings = [load_finding(category, finding_id) for finding_id in ids]
    groups = introductions.group_findings(findings)
    assert len(groups) == 1
    introduction = introductions.group_introduction(*groups[0])
    assert "the finding '" not in introduction
    assert "Depending on the circumstances" in introduction
    remediation = introductions.group_remediation_introduction(*groups[0])
    assert "address the identified findings" not in remediation
    assert "verify their effectiveness" in remediation


def test_smb_remediation_introduction_covers_only_observed_findings():
    findings = [load_finding("smb", f"SMB-00{index}") for index in range(1, 5)]
    intro = introductions.group_remediation_introduction("SMB", findings)
    assert "Server Message Block (SMB)" in intro
    assert "require SMB signing" in intro
    assert "disable SMB version one (SMBv1)" in intro
    assert "restrict unnecessary anonymous and Guest access" in intro
    assert "review and restrict share permissions" in intro
    assert "test compatibility" in intro
    paragraphs = intro.split("\n\n")
    assert len(paragraphs) == 2
    assert "review and restrict share permissions." in paragraphs[0]
    assert paragraphs[1].startswith("Prioritise changes")
    report = html.render_html(findings)
    assert f'<div class="text">{intro}</div>' in report
    parser = ReportParser()
    parser.feed(report)
    assert parser.copy_texts[1] == intro


def test_remediation_introduction_deduplicates_actions_and_handles_unknown_findings():
    findings = [
        load_finding("adcs", "ADCS-ESC1"),
        load_finding("adcs", "ADCS-ESC15"),
        Finding("ADCS-UNKNOWN", "<untrusted>", "", ""),
    ]
    report = html.render_html(findings)
    parser = ReportParser()
    parser.feed(report)
    intro = parser.copy_texts[1]
    assert intro.count("secure vulnerable certificate templates") == 1
    assert "address the identified findings" in intro
    assert "<untrusted>" not in report


def test_incomplete_checks_are_collapsed_after_findings_and_escaped():
    finding = Finding("TEST-003", "Example", "Comment", "Fix")
    report = html.render_html([finding], ["SMB - host <one>: Unknown", "LDAP - host: Failed"])
    section = '<details class="incomplete"><summary>Incomplete checks (2 entries)</summary>'
    assert section in report
    assert report.index("TEST-003 - Example") < report.index(section) < report.index("<footer>")
    assert "SMB - host &lt;one&gt;: Unknown" in report
    assert "LDAP - host: Failed" in report
    assert 'class="incomplete"' not in html.render_html([finding], [])


def test_html_singular_report_counts():
    finding = Finding("TEST-003", "Example", "Comment", "Fix")
    report = html.render_html([finding], ["SMB: Failed"])
    assert 'aria-live="polite">1 finding</p>' in report
    assert "Incomplete checks (1 entry)" in report
    assert 'cards.length === 1 ? "finding" : "findings"' in report


def test_run_exports_all_findings_without_markdown_files(monkeypatch, tmp_path):
    mapped = Finding("SMB-001", "Mapped", "Comment", "Fix", evidence=["proof"])
    unmapped = Finding("OTHER-001", "Unmapped", "Other", "Fix")
    old_markdown = tmp_path / "findings-old.md"
    old_markdown.write_text("previous report", encoding="utf-8")
    def fake_check(password):
        results.record_findings([mapped, unmapped])
        return password

    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setitem(
        check.AVAILABLE_CHECKS, "test-report", check.CheckDefinition(fake_check, False)
    )

    check.run_selected_checks(["test-report"])
    report = (tmp_path / "ad-kit_findings_test-report.html").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "ad-kit_findings_test-report.json").read_text(encoding="utf-8"))
    assert "SMB-001 - Mapped" in report and "OTHER-001 - Unmapped" in report
    assert [item["id"] for item in data["findings"]] == ["OTHER-001", "SMB-001"]
    assert list(tmp_path.glob("findings-*.md")) == [old_markdown]
    assert old_markdown.read_text(encoding="utf-8") == "previous report"

    check.run_selected_checks([])
    assert "No findings were generated." in (tmp_path / "ad-kit_findings_selected.html").read_text(
        encoding="utf-8"
    )
    assert json.loads((tmp_path / "ad-kit_findings_selected.json").read_text(encoding="utf-8")) == {
        "findings": []
    }


def test_full_run_writes_reports(monkeypatch, tmp_path):
    finding = Finding("SMB-001", "Mapped", "Comment", "Fix")
    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        check, "run_ldap_checks",
        lambda: results.record_findings([finding]),
    )
    monkeypatch.setattr(check, "run_smb_checks", lambda *_: "password")
    monkeypatch.setattr(check, "_run_authed", lambda _name, _check, password: password)

    check.run_checks()

    assert "SMB-001 - Mapped" in (tmp_path / "ad-kit_findings_all.html").read_text(encoding="utf-8")
    assert not list(tmp_path.glob("findings-*.md"))
    assert json.loads((tmp_path / "ad-kit_findings_all.json").read_text(encoding="utf-8"))[
        "findings"
    ][0]["id"] == "SMB-001"


def test_selected_check_reports_preserve_other_runs(monkeypatch, tmp_path):
    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    for module in ("ldap", "smb"):
        monkeypatch.setitem(
            check.AVAILABLE_CHECKS, module, check.CheckDefinition(
                lambda password, name=module: (
                    results.record_findings([Finding(name, name, name, "")]), password
                )[1],
                False,
            )
        )
    full_report = tmp_path / "ad-kit_findings_all.html"
    full_xml = tmp_path / "ad-kit_findings_all.xml"
    full_report.write_text("full report", encoding="utf-8")
    full_xml.write_text("full xml", encoding="utf-8")

    check.run_selected_checks(["ldap", "smb"])
    combined = tmp_path / "ad-kit_findings_ldap_smb.html"
    assert "ldap - ldap" in combined.read_text(encoding="utf-8")
    assert "smb - smb" in combined.read_text(encoding="utf-8")
    assert (tmp_path / "ad-kit_findings_ldap_smb.json").exists()
    assert not (tmp_path / "ad-kit_findings_ldap_smb.xml").exists()
    check.run_selected_checks(["ldap"])
    assert (tmp_path / "ad-kit_findings_ldap.html").exists()
    assert combined.exists()
    assert full_report.read_text(encoding="utf-8") == "full report"
    assert full_xml.read_text(encoding="utf-8") == "full xml"


def test_excluded_checks_are_not_in_report_filename(monkeypatch, tmp_path):
    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    for module in ("ldap", "smb"):
        monkeypatch.setitem(
            check.AVAILABLE_CHECKS, module, check.CheckDefinition(lambda password: password, False)
        )

    result = CliRunner().invoke(app, ["check", "ldap", "smb", "--exclude", "smb"])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "ad-kit_findings_ldap.html").exists()
    assert not (tmp_path / "ad-kit_findings_ldap_smb.html").exists()


def test_direct_multiple_checks_write_one_combined_report(monkeypatch, tmp_path):
    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    for module in ("ldap", "smb"):
        monkeypatch.setitem(
            check.AVAILABLE_CHECKS, module, check.CheckDefinition(lambda password: password, False)
        )

    result = CliRunner().invoke(app, ["check", "ldap", "smb"])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "ad-kit_findings_ldap_smb.html").exists()
    assert not (tmp_path / "ad-kit_findings_ldap.html").exists()
    assert not (tmp_path / "ad-kit_findings_smb.html").exists()


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["check"], "all"),
        (["check", "all"], "all"),
        (["check", "ldap"], ["ldap"]),
        (["check", "ldap", "smb", "pass-pol"], ["ldap", "smb", "pass-pol"]),
        (["check", "script-path", "delegation"], ["scriptPath", "delegation"]),
        (["check", "pass-pol", "dns"], ["pass-pol", "dns"]),
    ],
)
def test_cli_dispatches_checks(monkeypatch, args, expected):
    calls = []
    monkeypatch.setattr(check, "run_checks", lambda **_kwargs: calls.append("all") or True)
    monkeypatch.setattr(
        check,
        "run_selected_checks",
        lambda modules, **_kwargs: calls.append(modules) or True,
    )

    result = CliRunner().invoke(app, args, input="y\n")
    assert result.exit_code == 0, result.output
    assert calls == [expected]


@pytest.mark.parametrize("module", ["", " "])
def test_cli_rejects_empty_selected_check_names(monkeypatch, module):
    monkeypatch.setattr(
        check, "run_selected_checks", lambda *_args, **_kwargs: pytest.fail("checks ran")
    )
    result = CliRunner().invoke(app, ["check", "ldap", module])
    assert result.exit_code != 0
    assert "Check names cannot be empty" in result.output


def test_cli_rejects_removed_run_command():
    result = CliRunner().invoke(app, ["check", "run", "ldap"])
    assert result.exit_code != 0
    assert "No such command" in ANSI_ESCAPE_PATTERN.sub("", result.output)


def test_check_help_shows_direct_multiple_check_syntax():
    result = CliRunner().invoke(app, ["check", "--help"])
    assert result.exit_code == 0
    assert "ad-kit check ldap smb" in ANSI_ESCAPE_PATTERN.sub("", result.output)


@pytest.mark.parametrize("args", [["check", "--markdown"], ["check", "ldap", "--markdown"]])
def test_cli_rejects_removed_markdown_option(args):
    result = CliRunner().invoke(app, args)
    assert result.exit_code != 0
    assert "No such option: --markdown" in ANSI_ESCAPE_PATTERN.sub("", result.output)
