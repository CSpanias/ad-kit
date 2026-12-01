from contextlib import contextmanager, nullcontext
from io import StringIO

from rich.console import Console

from ad_kit.commands.checks import unauthenticated
from ad_kit.core.checks import CheckEvidence
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.reporting.html import render_html
from ad_kit.reporting.markdown import format_finding_sections


def test_ldap_findings_render_table_evidence_and_query_details(monkeypatch):
    findings = [
        Finding(id, id, "commentary", "remediation", affected_assets=["dc1", "dc2"])
        for id in ("LDAP-001", "LDAP-002", "LDAP-003")
    ]
    results = [{
        "dc_hostname": "dc1",
        "signing": "[red]✗ Not Required[/red]",
        "channel_binding": "[red]✗ Not Enforced[/red]",
        "anonymous_bind": "[red]✗ Permitted[/red]",
    }]
    captured = []
    monkeypatch.setattr(unauthenticated, "ldap_check", lambda: (results, findings))
    monkeypatch.setattr(unauthenticated, "record_findings", captured.extend)
    monkeypatch.setattr(unauthenticated, "_show_anonymous_evidence", lambda *_args: False)
    evidence = [
        CheckEvidence(
            "ldap-dc1",
            [],
            "\n".join((
                "Target: dc1",
                "LDAP signing: unsigned NTLM/SASL bind with empty username and password",
                "Response: bind succeeded",
                "Channel binding: LDAPS NTLM bind with test identity test-user and no CBT",
                "Response: accepted",
                "Channel binding: repeat with an invalid CBT",
                "Response: invalid credentials",
                "Channel binding result: Not Enforced",
            )),
            "",
        ),
        CheckEvidence(
            "ldap-anonymous-users-dc1",
            [],
            "\n".join((
                "Target: dc1",
                "Bind: NTLM/SASL with empty username and password",
                "Search base: DC=example,DC=test",
                "Filter: (objectCategory=person)",
                "Bind response: success",
                "Search response: success; 2 user entries returned",
                "Users:",
                "  alice",
                "  bob",
            )),
            "",
        ),
    ]
    monkeypatch.setattr(
        unauthenticated, "capture_check_evidence",
        lambda: _evidence_context(evidence),
    )

    unauthenticated.run_ldap_checks()

    assert captured == findings
    for finding in findings:
        assert finding.screenshot_steps[0].table is not None
        assert finding.technical_details.startswith("- Target: `dc1`")
        assert "**" not in finding.technical_details
        assert "Additional affected DCs" not in finding.technical_details
        assert "Additional affected DCs" not in repr(finding.screenshot_steps[0].table.rows)
    assert findings[0].technical_details == (
        "- Target: `dc1`\n"
        "- LDAP signing: unsigned NTLM/SASL bind with empty username and password\n"
        "- Response: `bind succeeded`"
    )
    assert findings[1].technical_details == (
        "- Target: `dc1`\n"
        "- Channel binding test: LDAPS NTLM bind with test identity `test-user` and no CBT\n"
        "- Response: `accepted`\n"
        "- Channel binding test: repeat with an invalid CBT\n"
        "- Response: `invalid credentials`\n"
        "- Channel binding result: `Not Enforced`"
    )
    assert findings[2].screenshot_steps[0].table.rows[-1] == (
        "Returned accounts", "alice\nbob"
    )
    expected = (
        "- Target: `dc1`\n"
        "- Bind: NTLM/SASL with empty username and password\n"
        "- Filter: `(objectCategory=person)`\n"
        "- Bind response: `success`\n"
        "- Search response: `success;` (2 user entries returned)\n"
        "- Returned accounts: `alice`, `bob`"
    )
    assert findings[2].technical_details == expected
    assert expected in format_finding_sections(findings[2])["Commentary"]
    report = render_html(findings)
    assert "<li>Search response: <code>success;</code> (2 user entries returned)</li>" in report
    assert "<li>Returned accounts: <code>alice</code>, <code>bob</code></li>" in report


def _evidence_context(records):
    @contextmanager
    def captured():
        yield records

    return captured()


def test_ldap_account_details_escape_individual_accounts_and_show_omission_count():
    finding = Finding("LDAP-003", "LDAP", "", "")
    accounts = ["alice", "svc_ops", "user`one", "<user>", "fifth", "sixth"]

    unauthenticated._set_ldap_technical_details(
        finding, [("Returned accounts", "present")], accounts
    )

    assert finding.technical_details == (
        "- Returned accounts: `alice`, `svc_ops`, ``user`one``, `<user>` (+2 more accounts)"
    )
    report = render_html([finding])
    assert (
        "<li>Returned accounts: <code>alice</code>, <code>svc_ops</code>, "
        "<code>user`one</code>, <code>&lt;user&gt;</code> (+2 more accounts)</li>"
    ) in report


def test_anonymous_smb_table_keeps_partial_errors_and_omission_count():
    output = "\n".join((
        "Target: host",
        "Session: SMB login with empty username and password (null)",
        "",
        "Method: SRVS RPC share-name enumeration",
        "Shares:",
        *(f"  share-{index}" for index in range(6)),
        "Error: connection interrupted",
        "",
        "Method: SAMR RPC account enumeration",
        "Users:",
        "Result: user enumeration denied",
    ))

    rows, highlighted = unauthenticated._anonymous_smb_rows(output)

    assert rows[0] == ("Target", "host")
    assert rows[1] == ("Session", "SMB login with empty username and password (null)")
    assert "share-0" in rows[2][1]
    assert "(+2 more entries)" in rows[2][1]
    assert "Error: connection interrupted" in rows[2][1]
    assert rows[3] == (
        "SAMR RPC account enumeration", "No entries returned\nResult: user enumeration denied"
    )
    assert highlighted == (2,)
    assert unauthenticated._anonymous_smb_detail(*rows[1]) == (
        "- Session: SMB login with empty username and password (null)"
    )
    assert unauthenticated._anonymous_smb_detail(*rows[2]) == (
        "- SRVS RPC share-name enumeration: `share-0`, `share-1`, `share-2`, `share-3`, "
        "(+2 more entries), Error: connection interrupted"
    )
    assert unauthenticated._anonymous_smb_detail("SAMR", "alice\nbob") == (
        "- SAMR: `alice`, `bob`"
    )


def test_writable_smb_screenshot_budgets_rows_and_counts_hidden_shares_and_errors():
    output = "\n".join((
        "Target: host",
        "Method: authenticated SMB and SRVS RPC; no files created",
        *(f"Share: share-{index}; permissions: READ, WRITE" for index in range(6)),
        "Error: first probe failed",
        "Error: second probe failed",
    ))
    all_rows = unauthenticated._writable_share_rows(output)
    rows, omissions = unauthenticated._bounded_writable_share_rows(all_rows)
    step = unauthenticated._screenshot_table(
        "Writable shares",
        ("Share", "Reported permissions"),
        rows,
        output="\n".join(output.splitlines()[:2]),
        omission_note="; ".join(omissions),
    )

    assert len(step.table.rows) == 5
    assert step.table.omission_note == (
        "+4 more shares not shown; +1 more errors not shown"
    )
    assert "first probe failed" in repr(step.table.rows)
    assert "second probe failed" not in repr(step.table.rows)
    assert len(step.output.splitlines()) == 2


def test_asrep_details_only_include_relevant_accounts_and_redacted_response():
    finding = Finding("ASREP-002", "Privileged AS-REP", "commentary", "remediation")
    finding.evidence_table = EvidenceTable("", ("Account",), [("alice",)])
    output = "\n".join((
        "$krb5asrep$23$alice@example.test:abc[REDACTED]",
        "$krb5asrep$23$bob@example.test:def[REDACTED]",
    ))

    rows = unauthenticated._asrep_evidence_rows(finding, output)

    assert rows == [(
        "alice@example.test", "$krb5asrep$23$alice@example.test:abc[REDACTED]"
    )]
    assert "bob" not in repr(rows)


def test_asrep_findings_show_only_redacted_responses_for_relevant_accounts(monkeypatch):
    base = Finding(
        "ASREP-001", "AS-REP", "commentary", "remediation",
        evidence_table=EvidenceTable("", ("Account",), [("alice",), ("bob",)]),
    )
    privileged = Finding(
        "ASREP-002", "Privileged AS-REP", "commentary", "remediation",
        evidence_table=EvidenceTable(
            "", ("Account", "Group(s)"), [("alice", "Domain Admins")]
        ),
    )
    captured_findings = []
    records = [CheckEvidence(
        "asreproast-hashes",
        [],
        "$krb5asrep$23$alice@example.test:abc[REDACTED]\n"
        "$krb5asrep$23$bob@example.test:def456789",
        "",
    )]
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "console", Console(file=StringIO()))
    monkeypatch.setattr(unauthenticated, "record_findings", captured_findings.extend)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "192.0.2.1",
        "domain": "example.test",
        "standard_user": "tester",
        "domain_users_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "asreproast_check", lambda *_args: (
        {"accounts": ["alice", "bob"]}, [base]
    ))
    monkeypatch.setattr(
        unauthenticated, "asreproast_privileged_check",
        lambda *_args: ({"alice": ["Domain Admins"]}, [privileged]),
    )
    monkeypatch.setattr(
        unauthenticated, "capture_check_evidence", lambda: _evidence_context(records)
    )

    unauthenticated.run_asreproast_checks("secret")

    assert captured_findings == [base, privileged]
    base_step, privileged_step = base.screenshot_steps[0], privileged.screenshot_steps[0]
    assert base_step.table is None and privileged_step.table is None
    assert (
        "Account: alice@example.test\n"
        "AS-REP response: $krb5asrep$23$alice@example.test:abc[REDACTED]"
    ) in base_step.output
    assert (
        "Account: bob@example.test\n"
        "AS-REP response: $krb5asrep$23$bob@example.test:def[REDACTED]"
    ) in base_step.output
    assert "Correlated privileged groups: Domain Admins" in privileged_step.output
    assert "bob@example.test" not in privileged_step.output
    assert "456789" not in base_step.output
    assert "GetNPUsers.py" in privileged_step.output
    assert not privileged.technical_details
    assert privileged.commentary_note_after_evidence
    assert (
        '<mark class="screenshot-proof">Domain Admins</mark>'
    ) in render_html([privileged])


def test_tombstone_screenshot_uses_redacted_ldap_object_table(monkeypatch):
    finding_list = []
    record = CheckEvidence(
        "tombstone-192.0.2.1",
        [],
        "\n".join((
            "Target: 192.0.2.1",
            "Bind: authenticated NTLM/SASL; password not recorded",
            "Bind response: authenticated as 'EXAMPLE\\\\tester'",
            "Filter: (isDeleted=TRUE)",
            "Attributes: sAMAccountName, description, name, isDeleted, lastKnownParent",
            "Search scope: domain naming context",
            "Search base: CN=Deleted Objects,DC=example,DC=test",
            "Control: show deleted objects",
            "Search response: success; 1 entries returned",
            "Object: 'CN=Alice,DC=example,DC=test'",
            "  sAMAccountName: 'alice'",
            "  description: 'password: [REDACTED]'",
            "  lastKnownParent: 'OU=Users,DC=example,DC=test'",
        )),
        "",
    )
    monkeypatch.setattr(unauthenticated, "console", Console(file=StringIO()))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "track_items", lambda items, _label: items)
    monkeypatch.setattr(unauthenticated, "record_findings", finding_list.extend)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "standard_user": "tester", "domain": "example.test",
    })
    monkeypatch.setattr(unauthenticated, "tombstone_check", lambda *_args: {
        "dc_hostname": "DC1",
        "deleted_objects": 1,
        "sam_account_names": ["alice"],
        "status": "Enumerated",
    })
    monkeypatch.setattr(
        unauthenticated, "capture_check_evidence", lambda: _evidence_context([record])
    )

    unauthenticated.run_tombstone_checks("secret")

    finding = finding_list[0]
    step = finding.screenshot_steps[0]
    assert step.table.rows == [(
        "CN=Alice,DC=example,DC=test",
        "alice",
        "OU=Users,DC=example,DC=test",
    )]
    assert "description" not in repr(step.table.rows)
    assert "Filter" in finding.technical_details
    assert "secret" not in finding.technical_details
    assert "CN=Deleted Objects,DC=example,DC=test" in finding.technical_details
    assert "Attributes" not in finding.technical_details
    assert "Search scope" not in finding.technical_details


def test_screenshot_table_keeps_both_row_and_host_omission_counts():
    step = unauthenticated._screenshot_table(
        "SMB evidence",
        ("Probe", "Result"),
        [(f"Probe {index}", "observed") for index in range(7)],
        omission_note="+2 more hosts.",
    )

    assert step.table is not None
    assert step.table.display_limit == 5
    assert step.table.omission_note == "+2 more rows not shown. +2 more hosts."


def test_technical_details_inline_code_handles_backticks_and_line_breaks():
    assert unauthenticated._inline_code("filter `value`\nnext") == (
        "``filter `value` next``"
    )
