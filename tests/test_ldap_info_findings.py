import io
import xml.etree.ElementTree as ET
from contextlib import nullcontext

import pytest
from rich.console import Console

from ad_kit.checks import ldap_info
from ad_kit.commands.checks import privileged
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.reporting import json as json_report
from ad_kit.reporting import sureformat
from ad_kit.reporting.html import render_html, screenshot_card_image_pages
from ad_kit.reporting.markdown import format_finding_sections, parse_reference_link


def test_info_query_separates_username_and_preserves_value(monkeypatch):
    monkeypatch.setattr(ldap_info, "authenticated_ldap_search", lambda *_args: ([object()], "dc"))
    monkeypatch.setattr(ldap_info, "ldap_attributes", lambda _row: {
        "samaccountname": [b"freya"], "info": [b"Lab credential token: FAKE-TOKEN"],
    })
    result = ldap_info.ldap_info_check("dc", "user", "password", "example.test")

    assert result["info_fields"] == [
        {"user": "freya", "value": "Lab credential token: FAKE-TOKEN"}
    ]


def test_combined_ldap_info_query_preserves_values_and_filters(monkeypatch):
    rows = [
        {
            "samaccountname": [b"alice"], "objectclass": [b"top", b"user"],
            "description": [b"password note"], "info": [b"token note"],
            "userpassword": [b"hash1", b"hash2"], "unixuserpassword": [b"\xff"],
        },
        {
            "samaccountname": [b"group"], "objectclass": [b"group"],
            "description": [b"ignored"], "info": [b"group info"],
        },
    ]
    calls = []
    monkeypatch.setattr(ldap_info, "authenticated_ldap_search", lambda *args: (
        calls.append(args) or rows, "dc"
    ))
    monkeypatch.setattr(ldap_info, "ldap_attributes", lambda row: row)
    result = ldap_info.ldap_info_check("dc", "user", "password", "example.test")
    assert len(calls) == 1
    assert calls[0][5] == (
        "(|(&(objectClass=user)(description=*))(info=*)(userPassword=*)(unixUserPassword=*))"
    )
    assert result == {
        "descriptions": [{"user": "alice", "value": "password note"}],
        "info_fields": [
            {"user": "alice", "value": "token note"},
            {"user": "group", "value": "group info"},
        ],
        "user_passwords": ["User: alice userPassword: ['hash1', 'hash2']"],
        "unix_passwords": [r"User: alice unixUserPassword: b'\xff'"],
    }


def test_ldap_info_missing_account_name_is_incomplete(monkeypatch):
    monkeypatch.setattr(ldap_info, "authenticated_ldap_search", lambda *_args: ([{}], "dc"))
    monkeypatch.setattr(ldap_info, "ldap_attributes", lambda row: row)
    with pytest.raises(CheckExecutionError, match="account name"):
        ldap_info.ldap_info_check("dc", "user", "password", "example.test")


def test_ldap_info_table_shows_masked_previews(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)
    monkeypatch.setattr(privileged, "ldap_info_check", lambda *_args: {
        "descriptions": [{"user": "freya", "value": "password=secret"}],
        "info_fields": [{"user": "freya", "value": "token=abc"}],
        "user_passwords": ["User: freya userPassword: TestSecret"],
        "unix_passwords": ["User: freya unixUserPassword: abc"],
    })

    privileged.run_ldap_info_checks("password")

    text = output.getvalue()
    headers = [line for line in text.splitlines() if "Setting" in line]
    assert len(headers) == 1
    assert all(column in headers[0] for column in ("Object", "Attribute", "Value preview"))
    assert "Sensitive LDAP Attributes" in text
    assert "userPassword Values" in text
    assert "unixUserPassword Values" in text
    assert "Value preview" in text
    assert "pass[REDACTED]" in text
    assert "toke[REDACTED]" in text
    assert "Test[REDACTED]" in text
    assert "password=secret" not in text
    assert "token=abc" not in text
    assert "TestSecret" not in text
    assert "abc" not in text


@pytest.mark.parametrize(
    ("account_count", "include_info"),
    [(1, False), (1, True), (5, False), (7, False)],
)
def test_ldap_info_screenshot_redacts_and_bounds_attribute_previews(
    monkeypatch, account_count, include_info,
):
    findings = []
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", findings.extend)

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "ldap-info", [],
            "Target: dc\nBind response: authenticated as 'u:EXAMPLE\\\\user'\n"
            "Filter: (description=*)\n"
            f"Search response: success; {account_count} entries returned\n"
            + "\n".join(
                f"Object: 'CN=alice{index}'\n"
                f"  sAMAccountName: 'alice{index}'\n  description: 'password=secret'\n"
                "  info: 'token=abc'\n  userPassword: 'fake-hash'\n"
                "  unixUserPassword: 'another-hash'"
                for index in range(account_count)
            ),
            "partial query diagnostic: login-secret",
        )])
        return {
            "descriptions": [
                {"user": f"alice{index}", "value": "password=secret"}
                for index in range(account_count)
            ],
            "info_fields": [{"user": "alice0", "value": "token=abc"}] if include_info else [],
            "user_passwords": [], "unix_passwords": [],
        }

    monkeypatch.setattr(privileged, "ldap_info_check", check)
    privileged.run_ldap_info_checks("login-secret")
    finding = findings[0]
    step = finding.screenshot_steps[0]
    assert len(finding.screenshot_steps) == 1
    assert step.table is None
    assert "Source: authenticated LDAP attribute search" in step.output
    assert "Bind response:" not in step.output
    assert "Filter:" not in step.output and "Search response:" not in step.output
    assert step.output.count("Account: ") == min(account_count, 5)
    assert "Account: alice0\n  description: pass[REDACTED]" in step.output
    if account_count > 5:
        assert f"(+{account_count - 5} more affected attributes)" in step.output
        assert "Account: alice5" not in step.output
    assert len(finding.evidence_table.rows) == account_count + int(include_info)
    assert all(value not in repr(step) for value in ("password=secret", "token=abc", "fake-hash"))
    assert finding.commentary_excerpts[0].output == step.output
    commentary = format_finding_sections(finding)["Commentary"]
    assert "```text" in commentary and "pass[REDACTED]" in commentary
    assert all(value not in commentary for value in ("password=secret", "token=abc", "fake-hash"))
    assert ("  info: toke[REDACTED]" in step.output) is include_info
    assert "  userPassword:" not in step.output
    assert "[stderr]\npartial query diagnostic: [REDACTED]" in step.output
    assert "Captured query error: `partial query diagnostic: [REDACTED]`" in (
        finding.commentary_note
    )
    assert not finding.technical_details
    page, = screenshot_card_image_pages(finding)
    assert 'class="screenshot-card screenshot-card--probe"' in page
    assert '<mark class="screenshot-proof">alice0</mark>' in page
    assert '<mark class="screenshot-proof">description</mark>: pass[REDACTED]' in page
    assert '<mark class="screenshot-proof">(+' not in page


def test_ldap_info_reports_unparsed_password_result_without_exposing_it(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)
    monkeypatch.setattr(privileged, "ldap_info_check", lambda *_args: {
        "descriptions": [],
        "info_fields": [],
        "user_passwords": ["User: alice unexpected format SECRET"],
        "unix_passwords": [],
    })

    privileged.run_ldap_info_checks("password")

    assert "userPassword Values" in output.getvalue()
    assert "Unparsed (see evidence)" in output.getvalue()
    assert "SECRET" not in output.getvalue()


def test_ldap_info_reports_no_exposed_attributes(monkeypatch):
    messages = []
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "print_info", messages.append)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)
    monkeypatch.setattr(privileged, "ldap_info_check", lambda *_args: {
        "descriptions": [{"user": "alice", "value": "ordinary note"}],
        "info_fields": [],
        "user_passwords": [],
        "unix_passwords": [],
    })

    privileged.run_ldap_info_checks("password")

    assert messages == ["No sensitive LDAP attributes or password values found."]


@pytest.mark.parametrize(
    ("attributes", "expected_evidence"),
    [
        ({"description"}, 1),
        ({"info"}, 1),
        ({"userPassword"}, 1),
        ({"unixUserPassword"}, 1),
        ({"description", "info", "userPassword", "unixUserPassword"}, 4),
        (set(), 0),
    ],
)
def test_ldap_info_finding_covers_only_observed_attributes(
    monkeypatch, tmp_path, attributes, expected_evidence
):
    results = {
        "descriptions": [{"user": "alice", "value": "password note"}]
        if "description" in attributes else [{"user": "bob", "value": "ordinary note"}],
        "info_fields": [{"user": "alice", "value": "credential note"}]
        if "info" in attributes else [],
        "user_passwords": ["User: alice userPassword: example"]
        if "userPassword" in attributes else [],
        "unix_passwords": ["User: bob unixUserPassword: example"]
        if "unixUserPassword" in attributes else [],
    }
    findings = []
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "ldap-info", [], "Target: 192.0.2.1\nSearch response: success", "",
        )])
        return results

    monkeypatch.setattr(privileged, "ldap_info_check", check)
    monkeypatch.setattr(privileged, "record_findings", findings.extend)
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged.console, "print", lambda *_args: None)

    privileged.run_ldap_info_checks("password")

    if not attributes:
        assert findings == []
        return
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "LDAPINFO-001"
    assert "The operator authenticated as `user` (standard user) over LDAP" in (
        " ".join(finding.commentary.split())
    )
    assert finding.commentary_note_after_evidence
    assert not finding.technical_details
    table = finding.evidence_table
    assert finding.evidence_in_commentary
    assert table is not None
    assert table.columns == ("Object", "Attribute", "Value preview")
    assert len(table.rows) == expected_evidence
    assert table.introduction == (
        "The following LDAP attribute contained potentially sensitive information:"
        if expected_evidence == 1
        else "The following LDAP attributes contained potentially sensitive information:"
    )
    expected_rows = {
        "description": ("alice", "description", "pass[REDACTED]"),
        "info": ("alice", "info", "cred[REDACTED]"),
        "userPassword": ("alice", "userPassword", "exam[REDACTED]"),
        "unixUserPassword": ("bob", "unixUserPassword", "exam[REDACTED]"),
    }
    assert sorted(table.rows) == sorted(expected_rows[name] for name in attributes)
    if len(attributes) == 4:
        output = finding.screenshot_steps[0].output
        assert output.count("Account: alice") == 1
        assert output.count("Account: bob") == 1
        assert output.index("  userPassword:") < output.index("Account: bob")
    assert all("password note" not in cell and "example" not in cell
               for row in table.rows for cell in row)
    assert "\n\n- " in finding.remediation
    assert "\n\n- " not in finding.remediation.split("\n\n- ", 1)[1]
    assert "rotate exposed credentials" in finding.remediation
    assert ("Before modifying password-related attributes" in finding.remediation) == bool(
        attributes & {"userPassword", "unixUserPassword"}
    )
    assert "The following attribute types" not in finding.commentary
    assert "\n- " not in finding.commentary
    assert len(finding.references) == len(set(finding.references))
    for reference in finding.references:
        label, target = parse_reference_link(reference)
        assert label.startswith(("Microsoft - ", "MITRE - "))
        assert f'href="{target}"' in render_html([finding])
    commentary = format_finding_sections(finding)["Commentary"]
    assert commentary.index("| Object |") < commentary.index("**Note**:")
    report = render_html([finding])
    assert report.index("<th>Object</th>") < report.index("<strong>Note</strong>:")

    json_report.reset()
    json_report.collect(findings)
    integration = json_report.get_findings()
    assert [item["id"] for item in integration] == ["LDAPINFO-001"]
    description = integration[0]["description"]
    assert description.index("[REDACTED]") < description.index("Note:")
    path = tmp_path / "findings.xml"
    sureformat.write_findings(path, "example.test", integration)
    entries = ET.parse(path).findall(".//vulnerability")
    assert [entry.attrib["id"] for entry in entries] == ["SC-9182"]
    assert entries[0].findtext("information") == integration[0]["description"]
    json_report.reset()
