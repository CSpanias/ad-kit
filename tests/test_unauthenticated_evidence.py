from contextlib import contextmanager, nullcontext
from io import StringIO

from rich.console import Console

from ad_kit.commands.checks import unauthenticated
from ad_kit.core.checks import CheckEvidence
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.reporting import results
from ad_kit.reporting.html import render_html
from ad_kit.reporting.json import integration_finding
from ad_kit.reporting.markdown import format_finding_sections


def test_ldap_findings_render_captured_excerpts_without_technical_details(monkeypatch):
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
                "Response: LDAPSessionError: invalidCredentials: data 52e",
                "Channel binding: repeat with an invalid CBT",
                "Response: LDAPSessionError: invalidCredentials: data 52e",
                "Channel binding result: Not Enforced",
            )),
            "partial probe diagnostic",
        ),
        CheckEvidence(
            "ldap-dc2",
            [],
            "\n".join((
                "Target: dc2",
                "Channel binding: LDAPS NTLM bind with test identity another-test-user and no CBT",
                "Response: LDAPSessionError: invalidCredentials: data 52e",
                "Channel binding: repeat with an invalid CBT",
                "Response: LDAPSessionError: invalidCredentials: data 52e",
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
        assert not finding.technical_details
        assert finding.commentary_note_after_evidence
        commentary = format_finding_sections(finding)["Commentary"]
        assert "Technical details" not in commentary
        if finding.id == "LDAP-002":
            assert "A sample of the captured LDAP probe results was:" not in commentary
            assert (
                "The LDAP channel-binding probe results for the affected DCs were:"
                in commentary
            )
            assert "- dc1" not in commentary and "- dc2" not in commentary
            assert "test-user" not in commentary and "another-test-user" not in commentary
            assert "| DC | Bind without CBT |" in commentary
            assert "| dc1 | Rejected (data 52e) |" in integration_finding(finding)["description"]
        else:
            assert commentary.index("```text") < commentary.index("- dc1") < commentary.index("- dc2")
    channel_finding = findings[1]
    assert channel_finding.evidence_table is not None
    assert "test-user" not in repr(channel_finding.evidence_table.rows)
    assert "data 52e" in repr(channel_finding.evidence_table.rows)
    assert "LDAP signing" not in format_finding_sections(channel_finding)["Commentary"]
    for finding in findings[:2]:
        assert "Captured probe error: `partial probe diagnostic`" in finding.commentary_note
        if finding.id != "LDAP-002":
            pass
    report = render_html(findings)
    assert "<th>Bind without CBT</th>" in report
    assert "<td>Not enforced (inferred)</td>" in report


def _evidence_context(records):
    @contextmanager
    def captured():
        yield records

    return captured()


def test_ldap_captured_accounts_are_escaped_and_omissions_are_not_highlighted(monkeypatch):
    finding = Finding("LDAP-003", "LDAP", "", "")
    finding.affected_assets = ["dc1"]
    accounts = ["alice", "svc_ops", "user`one", "<user>", "fifth", "sixth"]
    record = CheckEvidence(
        "ldap-anonymous-users-dc1", [],
        "Target: dc1\nUsers:\n" + "\n".join(f"  {account}" for account in accounts)
        + "\nError: partial search result",
        "",
    )
    monkeypatch.setattr(unauthenticated, "ldap_check", lambda: ([], [finding]))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    monkeypatch.setattr(
        unauthenticated, "capture_check_evidence", lambda: _evidence_context([record])
    )
    unauthenticated.run_ldap_checks()
    report = render_html([finding])
    assert "  (+2 more)" in report
    assert "Error: partial search result" in report


def test_anonymous_smb_excerpt_keeps_partial_errors_and_omission_count():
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

    excerpt = unauthenticated.cap_listing(
        unauthenticated.omit_denied_smb_enumeration(output)
    )

    assert excerpt.startswith("Target: host\nSession: SMB login with empty username")
    assert "Shares:\n  share-0" in excerpt
    assert "share-3" in excerpt and "share-4" not in excerpt
    assert "(+2 more)" in excerpt
    assert "Error: connection interrupted" in excerpt
    assert "SAMR" not in excerpt and "enumeration denied" not in excerpt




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
    base = load_finding("asreproast", "ASREP-001")
    format_counted_commentary(base, 7, "account", "accounts")
    base.evidence_table = EvidenceTable(
        "All affected accounts:", ("Account",),
        [("alice",), ("bob",), *((f"user{i}",) for i in range(5))],
    )
    base.evidence_in_commentary = True
    privileged = load_finding("asreproast", "ASREP-002")
    format_counted_commentary(privileged, 1, "account", "accounts", operator="tester")
    privileged.evidence_table = EvidenceTable(
        "Privileged accounts:", ("Account", "Group(s)"), [("alice", "Domain Admins")]
    )
    privileged.evidence_in_commentary = True
    captured_findings = []
    records = [CheckEvidence("asreproast", ["GetNPUsers.py", "example.test/"], "", ""), CheckEvidence(
        "asreproast-hashes",
        [],
        "$krb5asrep$23$alice@example.test:abc[REDACTED]\n"
        "$krb5asrep$23$bob@example.test:def456789\n"
        + "\n".join(f"$krb5asrep$23$user{i}@example.test:xyz456789" for i in range(5)),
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
    assert not privileged.technical_details
    assert privileged.commentary_note_after_evidence
    for finding in (base, privileged):
        commentary = format_finding_sections(finding)["Commentary"]
        assert commentary.index("$ GetNPUsers.py") < commentary.index("output file contained")
        assert "```text\n$krb5asrep$23$alice@example.test:abc[REDACTED]" in commentary
        assert "456789" not in commentary
        assert "$krb5asrep$23$alice@example.test:abc[REDACTED]" in (
            integration_finding(finding)["description"]
        )
    assert "bob@example.test" not in format_finding_sections(privileged)["Commentary"]
    base_commentary = format_finding_sections(base)["Commentary"]
    assert "(+2 more responses)" in base_commentary
    assert "$krb5asrep$23$user4@" not in base_commentary
    assert "- user4" in base_commentary
    assert '<pre class="commentary-excerpt"><code>$ GetNPUsers.py' in render_html([privileged])
    folded, = results._fold_base_findings([base, privileged])
    combined = format_finding_sections(folded)["Commentary"]
    assert "Do not require Kerberos pre-authentication" in combined
    assert "without authentication. The captured command was:" in combined
    assert combined.index("$ GetNPUsers.py") < combined.index("$krb5asrep$23$bob@")
    assert combined.index("$krb5asrep$23$bob@") < combined.index("Their privileged")
    assert combined.index("Their privileged") < combined.index(
        "The following seven accounts, including one privileged"
    )
    assert "Correlation identified" not in combined
    assert "- user4" in combined and "(+2 more responses)" in combined
    assert "456789" not in combined
    html = render_html([folded])
    assert html.index("$krb5asrep$23$bob@") < html.index("Their privileged")




def test_tombstone_commentary_reports_each_dc_count_without_a_table(monkeypatch):
    findings = []
    counts = {"1": 1, "2": 12, "3": 0}
    monkeypatch.setattr(unauthenticated, "console", Console(file=StringIO()))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "track_items", lambda items, _label: items)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ips": list(counts), "standard_user": "tester", "domain": "example.test",
    })
    monkeypatch.setattr(unauthenticated, "tombstone_check", lambda ip, *_args: {
        "dc_hostname": f"DC{ip}", "deleted_objects": counts[ip],
        "sam_account_names": [], "status": "Enumerated",
    })
    monkeypatch.setattr(unauthenticated, "record_findings", findings.extend)

    unauthenticated.run_tombstone_checks("secret")

    finding, = findings
    commentary = format_finding_sections(finding)["Commentary"]
    assert "one deleted object from the `DC1` DC and 12 deleted objects from the `DC2` DC." in commentary
    assert "DC3" not in commentary
    assert "Domain Controller | Deleted Objects" not in commentary
    assert "The following DCs" not in commentary
    assert "sAMAccountName" not in finding.commentary_note
    assert finding.affected_assets == ["DC1", "DC2"]


def test_technical_details_inline_code_handles_backticks_and_line_breaks():
    assert unauthenticated._inline_code("filter `value`\nnext") == (
        "``filter `value` next``"
    )
