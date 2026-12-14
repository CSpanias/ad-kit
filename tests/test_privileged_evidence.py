from contextlib import nullcontext

import pytest

from ad_kit.commands.checks import privileged
from ad_kit.commands.checks.privileged import (
    _adcs_proof_excerpt,
    _apply_finding_presentation,
    _kerberoast_screenshot_sample,
    _ldap_detail_lines,
    _limit_ace_blocks,
)
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.evidence_view import redact_roast_hashes
from ad_kit.core.finding import EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.reporting import results
from ad_kit.reporting.html import render_html
from ad_kit.reporting.json import integration_finding
from ad_kit.reporting.markdown import format_finding_sections


def test_finding_presentation_adds_table_and_captured_query_details():
    finding = Finding(
        "TEST-001", "Title", "Commentary", "Remediation",
        evidence_table=EvidenceTable(
            "Affected accounts:",
            ("Account", "Status"),
            [("alice", "Enabled")],
        ),
    )
    records = [
        CheckEvidence(
            "ldap-check",
            [],
            "\n".join((
                "Target: 192.0.2.10",
                "Bind response: authenticated as 'EXAMPLE\\\\tester'",
                "Filter: (sAMAccountName=alice)",
                "Attributes: sAMAccountName, userAccountControl",
                "Search response: success; 1 entries returned",
                "  userAccountControl: 512",
            )),
            "",
        ),
        CheckEvidence(
            "command-check",
            [
                "tool", "example/user:secret", "-dc-ip", "2001:db8::1",
                "-p", "secret", "-outputfile", "C:\\\\pentest\\\\raw.txt",
            ],
            "result",
            "",
        ),
    ]

    _apply_finding_presentation(
        finding, "Readable account table", records,
        {"ldap-check", "command-check"},
    )

    assert finding.screenshot_steps[0].title == "Readable account table"
    assert finding.screenshot_steps[0].table is not finding.evidence_table
    assert finding.screenshot_steps[0].table.rows == finding.evidence_table.rows
    assert "**ldap-check**:" in finding.technical_details
    assert "- Filter: `(sAMAccountName=alice)`" in finding.technical_details
    assert "success; 1 entries returned" not in finding.technical_details
    assert "Attributes:" not in finding.technical_details
    command = next(
        line for line in finding.technical_details.splitlines()
        if line.startswith("- Command:")
    )
    assert "example/user:[REDACTED]" in command
    assert "-dc-ip 2001:db8::1" in command
    assert "-p '[REDACTED]'" in command
    assert "-outputfile '<captured output file>'" in command
    assert "secret" not in finding.technical_details
    assert "### Technical details" not in finding.technical_details


def test_ldap_technical_details_keep_nondefault_base_and_material_errors():
    lines = _ldap_detail_lines("\n".join((
        "Target: 192.0.2.10",
        "Bind response: authenticated as 'EXAMPLE\\\\tester'",
        "Filter: (objectClass=user)",
        "Attributes: sAMAccountName",
        "Search scope: domain naming context",
        "Search base: DC=example,DC=test",
        "Search response: success; 10 entries returned",
        "Search base: CN=Deleted Objects,DC=example,DC=test",
        "Search response: size limit exceeded",
        "Error: partial LDAP result",
    )))

    assert "Target: 192.0.2.10" in lines
    assert "Bind response: authenticated as 'EXAMPLE\\\\tester'" in lines
    assert "Filter: (objectClass=user)" in lines
    assert "Search base: CN=Deleted Objects,DC=example,DC=test" in lines
    assert "Search response: size limit exceeded" in lines
    assert "Error: partial LDAP result" in lines
    assert not any(line.startswith(("Attributes:", "Search scope:")) for line in lines)
    assert not any("DC=example,DC=test" == line.removeprefix("Search base: ") for line in lines)
    assert not any(line.startswith("Search response: success;") for line in lines)


def test_screenshot_table_is_bounded_separate_and_does_not_change_finding_evidence():
    rows = [(f"user-{index}", "Enabled") for index in range(12)]
    source_table = EvidenceTable(
        "Affected accounts:",
        ("Account", "Status"),
        rows,
        omission_note="Existing evidence context.",
    )
    finding = Finding(
        "TEST-002", "Title", "Commentary", "Remediation",
        evidence_table=source_table,
        screenshot_steps=[
            ScreenshotStep("Raw proof", "Captured proof output."),
            ScreenshotStep("Follow-up", "Captured error: [REDACTED]."),
        ],
    )

    _apply_finding_presentation(finding, "Account sample", [], set())

    screenshot_table = finding.screenshot_steps[0].table
    assert screenshot_table is not None
    assert screenshot_table.display_limit == 5
    assert screenshot_table.rows == rows
    assert screenshot_table.omission_note.startswith("Existing evidence context.")
    assert "Showing 5 of 12 rows" in screenshot_table.omission_note
    assert "7 additional rows are omitted" in screenshot_table.omission_note
    assert source_table.display_limit is None
    assert source_table.omission_note == "Existing evidence context."
    assert source_table.rows == rows
    assert finding.screenshot_steps[0].new_card
    assert finding.screenshot_steps[1].new_card
    assert not finding.screenshot_steps[2].new_card
    assert render_html([finding]).count('class="screenshot-card"') == 2
    assert "[REDACTED]" in finding.screenshot_steps[2].output


def test_screenshot_table_preserves_lower_limit_and_existing_omission_text():
    table = EvidenceTable(
        "Affected accounts:",
        ("Account",),
        [(f"user-{index}",) for index in range(12)],
        display_limit=3,
        omission_note="Existing omission text.",
    )
    finding = Finding(
        "TEST-003", "Title", "Commentary", "Remediation", evidence_table=table
    )

    _apply_finding_presentation(finding, "Account sample", [], set())

    screenshot_table = finding.screenshot_steps[0].table
    assert screenshot_table is not None
    assert screenshot_table.display_limit == 3
    assert screenshot_table.omission_note.startswith("Existing omission text.")
    assert "Showing 3 of 12 rows" in screenshot_table.omission_note
    assert "9 additional rows are omitted" in screenshot_table.omission_note
    assert table.display_limit == 3
    assert table.omission_note == "Existing omission text."


def test_ace_screenshot_condensing_preserves_error_and_omission_count():
    blocks = [
        f"ACE[{index}] info\nTrustee (SID): user-{index}"
        for index in range(8)
    ]
    output = "Header\n" + "\n".join(blocks) + "\nError: captured read warning"

    excerpt = _limit_ace_blocks(output, limit=3)

    assert "ACE[0] info" in excerpt
    assert "ACE[2] info" in excerpt
    assert "ACE[3] info" not in excerpt
    assert "(+5 more matching ACE blocks)" in excerpt
    assert "Error: captured read warning" in excerpt


def test_kerberoast_excerpt_limits_rows_and_reports_omissions():
    output = "\n".join(
        f"HTTP/server{index}.example.test alice user{index} 2026-01-01"
        for index in range(7)
    )

    excerpt = _kerberoast_screenshot_sample(output, ["alice"], limit=5)

    assert excerpt.count("Account: alice") == 5
    assert "SPN: HTTP/server4.example.test" in excerpt
    assert "server5" not in excerpt
    assert excerpt.splitlines()[-1] == "(+2 more SPN rows)"


@pytest.mark.parametrize("account", ["SQL Service", "Name"])
def test_kerberoast_excerpt_presents_captured_spn_fields_without_a_table(account):
    output = (
        f"{'ServicePrincipalName':<24}  {'Name':<16}  MemberOf PasswordLastSet\n"
        f"{'-' * 24}  {'-' * 16}  {'-' * 8}\n"
        f"{'HTTP/server':<24}  {account:<16}  DomainAdmins 2026-01-01\n"
    )
    assert _kerberoast_screenshot_sample(output, [account]) == (
        f"Account: {account}\nSPN: HTTP/server"
    )


def test_kerberoast_excerpt_matches_complete_account_names_without_a_header():
    assert _kerberoast_screenshot_sample(
        "HTTP/server SQL Service DomainAdmins 2026-01-01", ["SQL", "SQL Service"]
    ) == "Account: SQL Service\nSPN: HTTP/server"


def test_kerberoast_partial_captured_output_is_not_described_as_complete():
    sample, partial = privileged._kerberoast_commentary_sample(
        "HTTP/server alice group date", ["alice", "bob"],
    )
    assert partial
    assert "Account: alice" in sample and "(+1 more account)" in sample


def test_kerberoast_account_summary_counts_unique_spns_and_keeps_other_accounts():
    output = "\n".join([
        *[f"HTTP/service{index} alice group date" for index in range(40)],
        "HTTP/service0 alice group date",
        "HTTPS/gateway bob group date",
    ])

    sample, partial = privileged._kerberoast_commentary_sample(
        output, ["alice", "bob"], account_summary=True,
    )

    assert not partial
    assert sample == (
        "Account: alice\nSample SPN: HTTP/service0\nAdditional SPNs: 39\n\n"
        "Account: bob\nSample SPN: HTTPS/gateway"
    )


@pytest.mark.parametrize(("captured", "redacted"), [
    (
        "$krb5asrep$23$alice@example.test:secret-checksum$secret-ciphertext",
        "$krb5asrep$23$alice@example.test:sec[REDACTED]",
    ),
    (
        "$krb5asrep$23$alice@example.test:[REDACTED]",
        "$krb5asrep$23$alice@example.test:[REDACTED]",
    ),
    (
        "$krb5tgs$23$*svc$EXAMPLE.TEST$HTTP/server*$secret-checksum$secret-ciphertext",
        "$krb5tgs$23$[REDACTED]",
    ),
    (
        "$krb5tgs$18$svc$EXAMPLE.TEST$*HTTP/server*$secret-checksum$secret-ciphertext",
        "$krb5tgs$18$[REDACTED]",
    ),
    (
        "$krb5tgs$18$svc$EXAMPLE.TEST$secret-checksum$secret-ciphertext",
        "$krb5tgs$18$[REDACTED]",
    ),
])
def test_roast_hash_redaction_keeps_only_the_permitted_prefix(captured, redacted):
    assert redact_roast_hashes("Captured: " + captured + "\nNext line") == (
        "Captured: " + redacted + "\nNext line"
    )
    assert redact_roast_hashes(redacted) == redacted


@pytest.mark.parametrize("notice_stream", ["stdout", "stderr"])
def test_kerberoast_cards_keep_relevant_accounts_and_errors_without_tables(
    monkeypatch, notice_stream,
):
    notice = "[-] CCache file is not found. Skipping..."
    base = Finding(
        "KERB-001", "SPNs", "Base commentary", "Remediation",
        evidence_table=EvidenceTable(
            "A full list of accounts associated with SPNs can be found below:",
            ("Account",), [("freya",), ("poppy",), ("bob",)],
        ), evidence_in_commentary=True,
    )
    finding = load_finding("kerberoast", "KERB-002")
    format_counted_commentary(finding, 2, "account", "accounts", operator="tester")
    finding.evidence_table = EvidenceTable(
        "", ("Account", "Privileged Group"),
        [("freya", "Domain Admins"), ("poppy", "Enterprise Admins")],
    )
    finding.evidence_in_commentary = True
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "ADKIT.TEST", "standard_user": "tester",
    })
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "kerberoast", ["GetUserSPNs.py", "example.test/tester:password"],
            "HTTP/server freya DomainAdmins 2026-01-01\n"
            "HTTP/server2 poppy EnterpriseAdmins 2026-01-01\n"
            "HTTP/other bob DomainUsers 2026-01-01\n"
            "[-] Principal: ADKIT.TEST\\freya - ticket request failed\n"
            "[-] Principal: ADKIT.TEST\\poppy - ticket request failed\n"
            "$krb5tgs$23$*freya$ADKIT.TEST$HTTP/server*$secret-material\n"
            + (notice if notice_stream == "stdout" else ""),
            "Error: partial ticket request failure\n"
            + (notice if notice_stream == "stderr" else ""),
        )])
        return {"accounts": ["freya", "poppy", "bob"], "privileged_groups": None}, [base, finding]

    monkeypatch.setattr(privileged, "kerberoast_check", check)
    privileged.run_kerberoast_checks("password")

    step = finding.screenshot_steps[0]
    assert step.table is None and step.wide and not step.wrap
    assert "Account: freya\nSPN: HTTP/server" in step.output
    assert "HTTP/other" not in step.output and "secret-material" not in step.output
    assert "ticket request failed" in step.output
    assert "partial ticket request failure" in step.output
    assert "freya: Domain Admins" in step.output
    assert "CCache" not in step.output and "CCache" not in finding.commentary_note
    assert finding.commentary_note_after_evidence
    assert "could not be fully assessed" in finding.commentary_note
    assert not finding.technical_details
    commentary = format_finding_sections(finding)["Commentary"]
    assert "SPN entries (summarised):" in commentary
    assert "Account: freya\nSPN: HTTP/server" in commentary
    assert "HTTP/other" not in commentary and "secret-material" not in commentary
    assert "example.test/tester:[REDACTED]" in commentary
    assert "password" not in finding.commentary_excerpts[0].output
    assert "SPN entries (summarised)" in integration_finding(finding)["description"]
    folded, = results._fold_base_findings([base, finding])
    combined = format_finding_sections(folded)["Commentary"]
    assert "password-derived cryptographic material" in combined
    assert "The captured command and a sample of SPN entries were:" in combined
    assert combined.index("Account: bob\nSample SPN: HTTP/other") < combined.index(
        "The following three accounts associated with SPNs, including two privileged"
    )
    assert "- bob" in combined and "secret-material" not in combined
    report = render_html([finding])
    assert 'class="screenshot-card screenshot-card--wide screenshot-card--probe"' in report
    for highlighted in ("ADKIT.TEST\\freya", "ADKIT.TEST\\poppy",
                        "Domain Admins", "Enterprise Admins"):
        assert f'<mark class="screenshot-proof">{highlighted}</mark>' in report


@pytest.mark.parametrize("account_count", [1, 4, 5, 6, 9])
def test_kerberoast_inline_sample_counts_distinct_accounts(monkeypatch, account_count):
    names = [f"user{index}" for index in range(account_count)]
    base = Finding(
        "KERB-001", "SPNs", "Base method.", "Remediation",
        evidence_table=EvidenceTable("", ("Account",), [(name,) for name in names]),
        evidence_in_commentary=True,
    )
    variant = Finding(
        "KERB-002", "Privileged SPNs", "Privileged method.", "Remediation",
        evidence_table=EvidenceTable(
            "", ("Account", "Group"), [("user0", "Domain Admins")]
        ),
        evidence_in_commentary=True,
    )
    output = "\n".join(
        [f"HTTP/service{index} {name} group date" for index, name in enumerate(names)]
        + ["HTTP/extra user0 group date", "HTTP/another user0 group date"]
        + ["$krb5tgs$23$*user0$EXAMPLE$HTTP/server*$secret-material"]
    )
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "tester",
    })
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "kerberoast", ["GetUserSPNs.py", "example/tester:password"], output, "",
        )])
        return {"accounts": names, "privileged_groups": {"user0": ["Domain Admins"]}}, [
            base, variant,
        ]

    monkeypatch.setattr(privileged, "kerberoast_check", check)
    privileged.run_kerberoast_checks("password")
    folded, = results._fold_base_findings([base, variant])
    commentary = format_finding_sections(folded)["Commentary"]
    excerpt = folded.commentary_excerpts[0].output
    expected_shown = min(account_count, 5)
    assert excerpt.count("Account: user") == expected_shown
    for index in range(account_count):
        assert (f"Sample SPN: HTTP/service{index}" in excerpt) == (index < expected_shown)
    assert "SPN: HTTP/extra" not in excerpt and "SPN: HTTP/another" not in excerpt
    assert "Additional SPNs: 2" in excerpt
    if account_count > 5:
        assert "a sample of SPN entries were:" in commentary
        noun = "account" if account_count == 6 else "accounts"
        assert f"(+{account_count - 5} more {noun})" in excerpt
    else:
        assert "a sample of SPN entries were:" in commentary
        assert "more account" not in excerpt
    assert "selected" not in commentary
    assert "secret-material" not in commentary and "password" not in excerpt
    assert "including one privileged" in commentary
    assert "the SPN entries were:" in integration_finding(variant)["description"]
    assert "SPN: HTTP/extra" not in render_html([base])
    base_description = integration_finding(base)["description"]
    assert base_description.index("The query identified") < base_description.index("```bash")
    assert base_description.count("Account: user0") == 1
    assert "- user0" not in base_description
    assert base.evidence_table.rows == [(name,) for name in names]


def test_adcs_excerpt_keeps_only_esc_specific_proof_fields():
    output = "\n".join((
        "Template Name : WebServer",
        "Display Name : Web Server",
        "Enrollee Supplies Subject : True",
        "Client Authentication : True",
        "Requires Manager Approval : False",
        "Number of Authorized Signatures Required : 0",
        "ESC1 : Vulnerable",
    ))

    excerpt = _adcs_proof_excerpt(output, "ADCS-ESC1")

    assert "Template Name : WebServer" in excerpt
    assert "Client Authentication : True" in excerpt
    assert "ESC1 : Vulnerable" in excerpt
    assert "Display Name" not in excerpt


def test_adcs_esc4_excerpt_preserves_template_control_permissions():
    output = "\n".join((
        "Template Name : WritableTemplate",
        "Object Control Permissions",
        "  Full Control Principals : EXAMPLE\\Domain Users",
        "  Write Dacl Principals : EXAMPLE\\Helpdesk",
        "[!] Vulnerabilities",
        "  ESC4 : User has dangerous permissions.",
    ))

    excerpt = _adcs_proof_excerpt(output, "ADCS-ESC4")

    assert "Full Control Principals : EXAMPLE\\Domain Users" in excerpt
    assert "Write Dacl Principals : EXAMPLE\\Helpdesk" in excerpt
    assert "ESC4 : User has dangerous permissions." in excerpt


@pytest.mark.parametrize("esc", [
    "ESC1", "ESC2", "ESC3", "ESC4", "ESC6", "ESC7", "ESC8", "ESC9",
    "ESC10", "ESC11", "ESC13", "ESC15", "ESC16", "ESC17",
])
@pytest.mark.parametrize("diagnostic_stream", ["stdout", "stderr", "web-stderr", "banner-only"])
def test_adcs_cards_preserve_classification_proof_and_errors_with_closing_notes(
    monkeypatch, esc, diagnostic_stream,
):
    from ad_kit.checks import adcs

    ca_level = {"ESC6", "ESC7", "ESC8", "ESC11", "ESC16"}
    section, name_field = (
        ("Certificate Authorities", "CA Name") if esc in ca_level
        else ("Certificate Templates", "Template Name")
    )
    fields = {
        "ESC2": "Any Purpose : True",
        "ESC3": "Enrollment Agent : True",
        "ESC4": "Object Control Permissions\n      Full Control Principals : Domain Users",
        "ESC6": "User Specified SAN : Enabled",
        "ESC9": "Enrollment Flag : NoSecurityExtension",
        "ESC11": "Enforce Encryption for Requests : Disabled",
        "ESC13": "Linked Groups : CN=Example,DC=example,DC=test",
        "ESC16": "Disabled Extensions : 1.3.6.1.4.1.311.25.2",
        "ESC17": "Server Authentication : True",
    }
    output = (
        f"{section}\n  0\n    {name_field} : TestObject\n"
        "    Enrollee Supplies Subject : True\n"
        "    Client Authentication : True\n"
        "    Schema Version : 1\n"
        "    Web Enrollment : Enabled\n"
        f"    {fields.get(esc, '')}\n"
        "    Requires Manager Approval : False\n"
        "    Number of Authorized Signatures Required : 0\n"
        f"    [!] Vulnerabilities\n      {esc} : Configuration requires review.\n"
    )
    banner = "Certipy v5.1.0 - by Oliver Lyak (ly4k)"
    retry = (
        "[!] Failed to connect to remote registry. "
        "Service should be starting now. Trying again..."
    )
    diagnostic = (
        "[!] Error checking web enrollment: timed out (login-secret)"
        if diagnostic_stream in {"stdout", "web-stderr"}
        else "[!] Could not retrieve optional configuration: login-secret"
    )
    output = retry + "\n" + output
    if diagnostic_stream == "stdout":
        output += diagnostic + "\n"
    stderr = banner + (
        "\n" + diagnostic if diagnostic_stream in {"stderr", "web-stderr"} else ""
    )
    findings = []
    records = []
    incomplete = []

    def run(name, _command):
        record = CheckEvidence(name, ["certipy", "find"], output, stderr)
        records.append(record)
        append_captured_evidence([record])
        return output

    monkeypatch.setattr(adcs, "run_check", run)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "tester", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", findings.extend)
    monkeypatch.setattr(privileged, "record_incomplete", lambda *args: incomplete.append(args))
    privileged.run_adcs_checks("login-secret")
    finding, = findings
    step, = finding.screenshot_steps
    assert step.table is None and not step.wrap
    assert step.title == f"TestObject: {esc}"
    assert "TestObject" in step.output and f"{esc} :" in step.output
    assert "Could not retrieve" not in step.output
    assert "timed out" not in step.output
    assert banner not in step.output and retry not in step.output
    assert "[stderr]" not in step.output
    assert "login-secret" not in step.output
    assert "login-secret" not in finding.commentary_note
    assert banner not in finding.commentary_note and retry not in finding.commentary_note
    assert ("Certipy also reported:" in finding.commentary_note) == (diagnostic_stream == "stderr")
    if diagnostic_stream == "stderr":
        assert diagnostic.replace("login-secret", "[REDACTED]") in finding.commentary_note
    if diagnostic_stream in {"stdout", "web-stderr"}:
        assert "Error checking web enrollment" not in finding.commentary_note
        assert incomplete == [(
            "AD CS web enrollment", "dc", diagnostic.replace("login-secret", "[REDACTED]"),
        )]
    else:
        assert not incomplete
    commentary = " ".join(finding.commentary.split())
    assert f"`TestObject` as {'potentially ' if esc == 'ESC15' else ''}affected" in commentary
    assert records[0].stdout == output and records[0].stderr == stderr
    assert not finding.technical_details
    assert finding.commentary_note_after_evidence
    commentary = format_finding_sections(finding)["Commentary"]
    assert commentary.index("Certipy classified") < commentary.index("```bash")
    assert "used [Certipy](https://github.com/ly4k/Certipy) to enumerate" in commentary
    assert "Certipy's `find` command" not in commentary
    assert "The captured command and related Certipy results were:" in commentary
    assert ". The captured command and related Certipy results were:" in commentary
    assert ". The captured command and related Certipy results were:" in (
        integration_finding(finding)["description"]
    )
    assert commentary.index(f"{esc} :") < commentary.index("**Note**:")
    assert "login-secret" not in commentary
    assert "The following certificate" not in commentary
    assert f"{esc} :" in integration_finding(finding)["description"]
    html = render_html([finding])
    assert "screenshot-card--probe" in html
    assert '<pre class="commentary-excerpt"><code>$ certipy find' in html


def test_adcs_web_enrollment_error_is_recorded_without_findings(monkeypatch):
    gaps = []
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "tester", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)
    monkeypatch.setattr(privileged, "record_incomplete", lambda *args: gaps.append(args))

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "adcs-find", [], "[!] Error checking web enrollment: timed out", "",
        )])
        return {}, []

    monkeypatch.setattr(privileged, "adcs_check", check)
    privileged.run_adcs_checks("password")
    assert gaps == [(
        "AD CS web enrollment", "dc", "[!] Error checking web enrollment: timed out",
    )]
