import io
from contextlib import contextmanager

import pytest
from rich.console import Console

from ad_kit.checks import kerberoast, ldap, nopac
from ad_kit.commands import check
from ad_kit.commands.checks import policy, privileged, unauthenticated
from ad_kit.core import console as console_helpers
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import CommentaryExcerpt, EvidenceTable, Finding, ScreenshotStep
from ad_kit.reporting import results, sureformat


@contextmanager
def no_progress(_message):
    yield


def failure(name):
    return CheckExecutionError(name, [], returncode=2, stderr="command failed")


@pytest.mark.parametrize("export_images", [False, True])
def test_final_incomplete_warning_is_separated_from_evidence(monkeypatch, tmp_path, export_images):
    results.reset()
    output = io.StringIO()
    monkeypatch.setattr(results, "console", Console(file=output, width=160))
    monkeypatch.setattr(results, "print_warning", lambda message: print(message, file=output))
    monkeypatch.setattr(results.screenshots, "export_screenshot_images", lambda *_args: 0)
    results.record_incomplete("Coercion", "DC", "probe failed", notify=False)
    print("SPOOLER service enabled", file=output)
    results.write_reports(tmp_path, export_images=export_images)
    assert "SPOOLER service enabled\n\nAssessment incomplete: 1 coverage gap." in output.getvalue()
    results.reset()


def test_image_success_and_incomplete_warning_are_adjacent_before_mapping_warning(
    monkeypatch, tmp_path,
):
    results.reset()
    output = io.StringIO()
    console = Console(file=output, color_system=None, width=200)
    monkeypatch.setattr(results, "console", console)
    monkeypatch.setattr(console_helpers, "console", console)
    monkeypatch.setattr(sureformat, "console", console)
    monkeypatch.setattr(results.screenshots, "export_screenshot_images", lambda *_args: 25)
    results.record_findings([Finding("DELEG-003", "Delegation", "Details.", "")])
    results.record_incomplete("Coercion", "DC", "probe failed", notify=False)
    console.print("Running coercion")

    try:
        results.write_reports(tmp_path, domain="example.test", export_images=True)
        assert output.getvalue() == (
            "Running coercion\n\n"
            f"[+] Wrote 25 screenshot-evidence images to {tmp_path / 'images'}\n"
            "[!] Assessment incomplete: 1 coverage gap. See the HTML report for details.\n"
            "\n[!] No SureFormat mapping found for finding: DELEG-003\n"
        )
    finally:
        results.reset()


def test_html_folds_base_finding_into_privileged_variant(tmp_path):
    from ad_kit.reporting import json as json_report

    base = Finding("KERB-001", "Kerberoast", "", "")
    base.evidence_table = EvidenceTable("All:", ("Account", "Privileged Group"), [
        ("svc", "-"), ("adm", "Domain Admins"),
    ])
    variant = Finding("KERB-002", "Kerberoast", "", "")
    variant.evidence_table = EvidenceTable("Priv:", ("Account", "Privileged Group"), [
        ("adm", "Domain Admins"),
    ])
    other = Finding("PASS-001", "Other", "", "")

    folded = results._fold_base_findings([base, variant, other])

    assert [f.id for f in folded] == ["KERB-002", "PASS-001"]
    assert folded[0].evidence_table.rows == [("svc", "-"), ("adm", "Domain Admins")]
    assert variant.evidence_table.rows == [("adm", "Domain Admins")]
    assert [f.id for f in results._fold_base_findings([base, other])] == [
        "KERB-001", "PASS-001"
    ]

    results.reset()
    results.record_findings([base, variant])
    assert [f["id"] for f in json_report.get_findings()] == ["KERB-001", "KERB-002"]
    results.reset()


def test_folding_keeps_only_privileged_screenshot():
    from ad_kit.core.finding import CommentaryExcerpt

    base = Finding("KERB-001", "Kerberoast", "", "")
    variant = Finding("KERB-002", "Kerberoast", "", "")
    base.commentary_evidence_intro = "The captured entries were:"
    base.commentary_excerpts = [CommentaryExcerpt("", "SPN: HTTP/server", "text")]
    base.technical_details = "All accounts query."
    variant.technical_details = "Privileged accounts query."
    base.screenshot_steps = [ScreenshotStep(
        "Accounts", "Source: LDAP",
        table=EvidenceTable("", ("Account",), [("ordinary",)]),
    )]
    variant.screenshot_steps = [ScreenshotStep(
        "Accounts", "Source: LDAP",
        table=EvidenceTable("", ("Account",), [("privileged",)]),
    )]

    folded = results._fold_base_findings([base, variant])

    assert folded[0].screenshot_steps == variant.screenshot_steps
    assert folded[0].technical_details == "Privileged accounts query."
    assert folded[0].commentary_excerpts == base.commentary_excerpts
    assert folded[0].commentary_evidence_intro == base.commentary_evidence_intro
    variant.screenshot_steps = list(base.screenshot_steps)
    assert results._fold_base_findings([base, variant])[0].screenshot_steps == base.screenshot_steps


def test_builtin_account_findings_combine_only_in_html_and_screenshots(monkeypatch, tmp_path):
    import json

    from ad_kit.core.findings import load_finding, load_finding_definition
    from ad_kit.reporting import json as json_report
    from ad_kit.reporting.html import screenshot_card_image_pages
    from ad_kit.reporting.markdown import format_finding_sections

    guest = load_finding("privileged_excessive", "PRIV-003")
    admin = load_finding("privileged_excessive", "PRIV-004")
    definition = load_finding_definition("privileged_excessive", "PRIV-004")
    method = definition["account_method"].format(
        operator="tester", account_status=(
            "the accounts `RenamedAdmin` and `Guest`, "
            "confirming that both were enabled"
        ),
    )
    for finding, label, name, rid in (
        (guest, "Guest", "Guest", "501"),
        (admin, "Administrator", "RenamedAdmin", "500"),
    ):
        finding.evidence_table = EvidenceTable(
            "Enabled:", ("Account", "sAMAccountName"), [(label, name)],
        )
        finding.evidence_in_commentary = True
        finding.show_evidence = False
        finding.commentary = finding.commentary.format(
            account_context=definition["account_context"], account_method=method,
        )
        finding.technical_details = "- Filter: `(objectSid=...)`"
        finding.screenshot_steps = [ScreenshotStep(label, f"RID: {rid}\nStatus: Enabled")]
        finding.commentary_excerpts = [
            CommentaryExcerpt("", f"Account: {label}\nsAMAccountName: {name}", "text")
        ]

    folded = results._fold_builtin_accounts([admin, guest])
    assert len(folded) == 1
    combined = folded[0]
    assert combined.id == "PRIV-003-004"
    assert combined.evidence_table is None
    assert combined.commentary.count("The operator authenticated") == 1
    status_sentence = combined.commentary.split(
        "`ACCOUNTDISABLE` flag was not set for", 1
    )[1].split(".", 1)[0]
    assert "`RenamedAdmin` and `Guest`" in status_sentence
    assert "RID" not in status_sentence
    assert "\n\nAn enabled `Guest`" not in combined.commentary
    assert combined.commentary_excerpts_introduction == (
        "Summaries of the captured LDAP account status for both accounts is listed below:"
    )
    assert all(not excerpt.introduction for excerpt in combined.commentary_excerpts)
    assert len(combined.commentary_excerpts) == 2
    rendered_commentary = format_finding_sections(combined)["Commentary"]
    assert rendered_commentary.count("```text") == 2
    assert "Summaries of the captured LDAP account status for both accounts is listed below:" in (
        rendered_commentary
    )
    assert combined.remediation.count("\n\n") == 1
    assert "\n- Disable" in combined.remediation
    assert "For the Guest account:" not in combined.remediation
    assert "For the Administrator account:" not in combined.remediation
    assert "| Account |" not in format_finding_sections(combined)["Commentary"]
    assert combined.references == list(dict.fromkeys([*admin.references, *guest.references]))
    assert combined.commentary.index("Compromise of the built-in `Administrator`") < (
        combined.commentary.index("An enabled `Guest`")
    )
    assert combined.remediation.index("Administrator account with") < (
        combined.remediation.index("Guest account status")
    )
    assert combined.remediation.index("Consider disabling the Administrator") < (
        combined.remediation.index("Guest account status")
    )
    pages = screenshot_card_image_pages(combined)
    assert len(pages) == 1
    assert pages[0].index("RID: 500") < pages[0].index("RID: 501")
    assert results._fold_builtin_accounts([guest]) == [guest]
    assert results._fold_builtin_accounts([admin]) == [admin]

    captured_images = []
    monkeypatch.setattr(
        results.screenshots, "export_screenshot_images",
        lambda findings, _directory: captured_images.extend(findings) or 0,
    )
    results.reset()
    try:
        results.record_findings([admin, guest])
        results.write_reports(tmp_path, domain="example.test", export_images=True)
        results.write_reports(tmp_path, run_name="json")
        report = (tmp_path / "ad-kit_findings_all.html").read_text(encoding="utf-8")
        xml = (tmp_path / "ad-kit_findings_all.xml").read_text(encoding="utf-8")
        json_output = json.loads(
            (tmp_path / "ad-kit_findings_json.json").read_text(encoding="utf-8")
        )
        assert "PRIV-003-004 - Built-in Administrator and Guest Accounts Enabled" in report
        assert "SC-10676" in xml and "SC-4958" in xml
        assert [finding["id"] for finding in json_report.get_findings()] == [
            "PRIV-003", "PRIV-004",
        ]
        assert [finding["id"] for finding in json_output["findings"]] == [
            "PRIV-003", "PRIV-004",
        ]
        assert [finding.id for finding in captured_images] == ["PRIV-003-004"]
    finally:
        results.reset()


def test_smb_keeps_successes_and_reports_each_incomplete_host(monkeypatch, tmp_path):
    results.reset()
    warnings = []
    monkeypatch.setattr(results, "print_warning", warnings.append)
    monkeypatch.setattr(unauthenticated, "print_warning", warnings.append)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "tester", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["A", "B", "C"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "progress", no_progress)

    def configuration(host, _dc, *, enumerate_users, domain=""):
        if host == "B":
            raise failure("smb-B")
        return {
            "host": host,
            "signing": "[red]✗ Disabled[/red]" if host == "A" else "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": False,
            "anonymous_shares": None, "anonymous_users": None,
            "anonymous_incomplete": [],
        }

    def writable(host, *_args):
        if host == "A":
            return [], ["command failed"]
        return ([{"name": "share", "permissions": ("WRITE",)}] if host == "C" else []), []

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", writable)
    password = "test-password-not-for-report"
    unauthenticated.run_smb_checks(password)
    assert len(warnings) == 2
    assert "SMB configuration could not be fully assessed on 1 host" in warnings[0]
    assert "SMB share-access checks could not be completed on 1 host" in warnings[1]
    assert all("smb-B" not in warning and "smb-writable-A" not in warning for warning in warnings)
    results.write_reports(tmp_path)
    report = (tmp_path / "ad-kit_findings_all.html").read_text(encoding="utf-8")
    assert "SMB-001" in report and "SMB-004" in report
    assert "Incomplete checks" in report
    assert "SMB configuration - B" in report
    assert "SMB share access - A" in report
    assert password not in report
    results.reset()


def test_smb_summarises_multiple_partial_and_unknown_hosts(monkeypatch, tmp_path):
    results.reset()
    warnings = []
    monkeypatch.setattr(results, "print_warning", warnings.append)
    monkeypatch.setattr(unauthenticated, "print_warning", warnings.append)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "tester", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["A", "B", "C"])
    monkeypatch.setattr(
        unauthenticated, "filter_hosts_without_dns", lambda hosts, *_args: (hosts, [], [])
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "progress", no_progress)

    def configuration(host, _dc, *, enumerate_users, domain=""):
        unknown = "[yellow]⚠ Unknown[/yellow]"
        return {
            "host": host,
            "signing": unknown if host in {"A", "B"} else "[green]✓ Enabled[/green]",
            "smbv1": unknown if host == "A" else "[green]✓ Disabled[/green]",
            "null_auth": None if host == "A" else False,
            "anonymous_shares": None, "anonymous_users": None,
            "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", lambda *_args: ([], []))
    unauthenticated.run_smb_checks("secret")
    assert len(warnings) == 1
    assert "2 hosts" in warnings[0]
    assert len(results._incomplete) == 2
    assert "SMB configuration - A: Unknown: signing, SMBv1, anonymous access" in results._incomplete
    assert "SMB configuration - B: Unknown: signing" in results._incomplete
    assert (tmp_path / "findings-smb-unknown-hosts.txt").read_text().splitlines() == ["A", "B"]
    results.reset()


def test_smb_unverified_identity_does_not_make_completed_checks_unknown(monkeypatch, tmp_path):
    results.reset()
    warnings = []
    monkeypatch.setattr(unauthenticated, "print_warning", warnings.append)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "tester", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["DC"])
    monkeypatch.setattr(
        unauthenticated, "filter_hosts_without_dns", lambda hosts, *_: (hosts, [], [])
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "progress", no_progress)
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", lambda *_args: ([], []))
    monkeypatch.setattr(unauthenticated, "smb_configuration_check", lambda host, *_args, **_kw: {
        "host": host, "signing": "[green]✓ Enabled[/green]",
        "smbv1": "[green]✓ Disabled[/green]", "null_auth": None, "guest_auth": False,
        "empty_auth": True, "anonymous_shares": 0, "anonymous_users": 0,
        "anonymous_shares_complete": True, "anonymous_users_complete": True,
        "anonymous_incomplete": [],
    })
    unauthenticated.run_smb_checks("secret")
    assert not warnings
    assert not results._incomplete
    assert not (tmp_path / "findings-smb-unknown-hosts.txt").read_text()
    results.reset()


def test_local_admin_dns_skip_notice_follows_table(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "print_info", lambda message: print(f"[*] {message}", file=output))
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_computers_exported": True,
    })
    monkeypatch.setattr(policy, "local_admin_check", lambda *_args: {
        "hosts": [], "domain_controllers": [], "no_dns_hosts": ["A", "B"],
    })
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    policy.run_local_admin_checks("secret")
    text = output.getvalue()
    assert "┘\n[*] Skipped 2 hosts without A or AAAA DNS records." in text


def test_smb_configuration_warnings_precede_share_access(monkeypatch, tmp_path):
    results.reset()
    output = io.StringIO()
    console = Console(file=output, width=160)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(
        unauthenticated, "print_warning", lambda message: print(message, file=output)
    )
    monkeypatch.setattr(unauthenticated, "progress", no_progress)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["A", "B"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)

    def configuration(host, _dc, *, enumerate_users, domain=""):
        if host == "B":
            raise failure("smb-B")
        return {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": True,
            "anonymous_shares": 1, "anonymous_users": None,
            "anonymous_incomplete": ["enumeration failed"],
        }

    def share_access(*_args):
        text = output.getvalue()
        assert text.index("SMB Checks - Hosts") < text.index("SMB configuration could not")
        assert "SMB anonymous enumeration could not" in text
        assert "SMB Checks - Share Access" not in text
        return [], ["share-access failed"]

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", share_access)
    unauthenticated.run_smb_checks("secret")
    text = output.getvalue()
    assert text.index("SMB Checks - Share Access") < text.index(
        "SMB share-access checks could not"
    )
    results.reset()








def test_ldap_and_nopac_continue_after_failed_controller(monkeypatch, tmp_path):
    results.reset()
    monkeypatch.setattr(ldap, "load_dc_hostnames", lambda: ["DC1.EXAMPLE", "DC2.EXAMPLE"])
    monkeypatch.setattr(
        ldap, "require_session", lambda: {"domain": "example.test", "dc_ip": "192.0.2.1"}
    )

    def ldap_check(host, _domain, _dns_server):
        failed = host == "DC2.EXAMPLE"
        return ({
            "dc_hostname": host,
            "signing": "[yellow]⚠ Unknown[/yellow]" if failed else "[red]✗ Not Required[/red]",
            "channel_binding": "Always",
            "anonymous_bind": "[yellow]⚠ Unknown[/yellow]",
            "anonymous_users": None,
        }, [("LDAP", "connection failed")] if failed else [], [])

    monkeypatch.setattr(ldap, "_check_controller", ldap_check)
    ldap_results, ldap_findings = ldap.ldap_check()
    assert ldap_findings[0].affected_assets == ["DC1.EXAMPLE"]
    assert ldap_results[1]["signing"] == "[yellow]⚠ Unknown[/yellow]"

    monkeypatch.setattr(nopac, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(nopac, "append_captured_evidence", lambda *_args: None)

    def nopac_get_tgt(client_name, password, domain, lmhash, nthash, kdcHost=None, requestPAC=True):
        if kdcHost == "192.0.2.2":
            raise OSError("KDC unavailable")
        return (b"\x00" * (1800 if requestPAC else 1700), None, b"", b"")

    monkeypatch.setattr(nopac, "getKerberosTGT", nopac_get_tgt)
    nopac_results, nopac_findings = nopac.nopac_check(
        ["192.0.2.1", "192.0.2.2"], "user", "secret", "example.test"
    )
    assert nopac_findings[0].affected_assets == ["192.0.2.1"]
    assert nopac_results[1]["status"] == "Unable to assess"
    assert len(results._incomplete) == 2
    results.reset()


def test_asrep_finding_survives_privileged_lookup_failure(monkeypatch, tmp_path):
    results.reset()
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_users_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "progress", no_progress)
    finding = Finding("ASREP-001", "AS-REP", "Comment", "Fix")
    monkeypatch.setattr(unauthenticated, "asreproast_check", lambda *_args: (
        {"account_count": 1, "accounts": ["user"]}, [finding]
    ))

    def failed_lookup(*_args):
        raise failure("privileged-lookup")

    monkeypatch.setattr(unauthenticated, "asreproast_privileged_check", failed_lookup)
    unauthenticated.run_asreproast_checks("secret")
    results.write_reports(tmp_path)
    report = (tmp_path / "ad-kit_findings_all.html").read_text(encoding="utf-8")
    assert "ASREP-001" in report
    assert "AS-REP privileged membership" in report
    results.reset()


def test_kerberoast_finding_survives_privileged_lookup_failure(monkeypatch, tmp_path):
    results.reset()
    header = f"{'ServicePrincipalName':<32}  {'Name':<16}  {'MemberOf':<12}  PasswordLastSet"
    row = f"{'HTTP/web.example.test':<32}  {'websvc':<16}  {'':<12}  <never>"
    monkeypatch.setattr(kerberoast, "run_check", lambda *_args, **_kwargs: header + "\n" + row)
    monkeypatch.setattr(kerberoast, "get_artefacts_dir", lambda: tmp_path)

    def failed_lookup(*_args):
        raise failure("privileged-lookup")

    monkeypatch.setattr(kerberoast, "get_account_privileged_groups", failed_lookup)
    result, findings = kerberoast.kerberoast_check("dc", "example.test", "user", "pw")
    assert result["accounts"] == ["websvc"] and result["privileged_groups"] is None
    assert [finding.id for finding in findings] == ["KERB-001"]
    assert any("Kerberoast privileged membership" in entry for entry in results._incomplete)
    results.reset()


@pytest.mark.parametrize(("check_name", "run_name", "finding_id"), [
    ("password_not_required_check", "run_password_not_required_checks", "PASS-002"),
])
@pytest.mark.parametrize("lookup_result", [
    {}, {"admin": ["Domain Admins", "DNSAdmins"]}, None,
])
def test_password_checks_preserve_findings_and_show_memberships(
    monkeypatch, check_name, run_name, finding_id, lookup_result
):
    results.reset()
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    finding = Finding(finding_id, "Password", "Comment", "Fix")
    finding.evidence_table = EvidenceTable(
        "Affected accounts:",
        ("Enabled Account", "Status"),
        [("ordinary", "Status"), ("Admin", "Status")],
    )
    monkeypatch.setattr(policy, check_name, lambda *_args: (
        {"accounts": ["ordinary", "Admin"], "account_count": 2}, [finding]
    ))

    def lookup(*_args):
        if lookup_result is None:
            raise failure("privileged-lookup")
        return lookup_result

    monkeypatch.setattr(policy, "get_account_privileged_groups", lookup)
    getattr(policy, run_name)("secret")
    text = output.getvalue()
    assert "ordinary" in text and "Admin" in text
    assert ("Privileged Group" in text) == (lookup_result is None or bool(lookup_result))
    assert results._findings == [finding]
    if lookup_result:
        assert "Domain Admins" in text and "DNSAdmins" in text
        assert any(
            row[0] == "Admin" and row[-1] == "Domain Admins, DNSAdmins"
            for row in finding.evidence_table.rows
        )
    if lookup_result is None:
        assert text.count("Unknown") == 2
        assert any(row[0] == "Admin" and row[-1] == "Unknown" for row in finding.evidence_table.rows)
        assert any("privileged membership" in entry for entry in results._incomplete)
    else:
        assert not results._incomplete
    results.reset()


@pytest.mark.parametrize(("check_name", "run_name"), [
    ("password_not_required_check", "run_password_not_required_checks"),
])
def test_password_checks_skip_membership_lookup_without_accounts(monkeypatch, check_name, run_name):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(policy, check_name, lambda *_args: ({"accounts": []}, []))
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)

    def unexpected_lookup(*_args):
        raise AssertionError("Group queries must be skipped when there are no affected accounts")

    monkeypatch.setattr(policy, "get_account_privileged_groups", unexpected_lookup)
    getattr(policy, run_name)("secret")
    assert "None found" in output.getvalue()
    assert "Privileged Group" not in output.getvalue()


def test_privileged_finding_survives_later_subcheck_failure(monkeypatch, tmp_path):
    results.reset()
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "progress", no_progress)
    finding = Finding("PRIV-001", "Privileged", "Comment", "Fix")
    monkeypatch.setattr(
        privileged, "privileged_excessive_check", lambda *_args: ({}, [finding])
    )

    def failed_builtin(*_args):
        raise failure("built-in")

    monkeypatch.setattr(privileged, "builtin_accounts_check", failed_builtin)
    with pytest.raises(CheckExecutionError):
        privileged.run_privileged_group_checks("secret")
    results.write_reports(tmp_path)
    assert "PRIV-001" in (tmp_path / "ad-kit_findings_all.html").read_text(encoding="utf-8")
    results.reset()


def test_privileged_tables_are_separated(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda _title: None)
    monkeypatch.setattr(privileged, "progress", no_progress)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "privileged_excessive_check", lambda *_args: ({
        "groups": {
            "Domain Admins": {"members": [], "member_count": 0, "percentage": 0,
                              "group_count": 0, "computer_count": 0, "other_count": 0,
                              "review": False},
            "Enterprise Admins": {"members": [], "member_count": 0, "percentage": 0,
                                  "group_count": 0, "computer_count": 0, "other_count": 0,
                                  "review": False},
        },
    }, []))
    monkeypatch.setattr(privileged, "builtin_accounts_check", lambda *_args: ({
        "administrator": {"enabled": False, "account_name": "Administrator"},
        "guest": {"enabled": False, "account_name": "Guest"},
    }, []))
    monkeypatch.setattr(privileged, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(privileged, "dcsync_check", lambda *_args: [])
    monkeypatch.setattr(privileged, "record_findings", lambda _findings: None)

    privileged.run_privileged_group_checks("secret")

    text = output.getvalue()
    assert text.count("┘\n\n") == 2
    assert "Built-in Account Status" in text
    assert "Unexpected DCSync Principals" in text


def test_skipped_module_is_listed_in_report(monkeypatch, tmp_path):
    finding = Finding("SMB-001", "SMB", "Comment", "Fix")
    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setitem(check.AVAILABLE_CHECKS, "successful-test", check.CheckDefinition(
        lambda password: (results.record_findings([finding]), password)[1], False
    ))

    def failed(_password):
        raise failure("failed-module")

    monkeypatch.setitem(
        check.AVAILABLE_CHECKS, "failed-test", check.CheckDefinition(failed, False)
    )
    check.run_selected_checks(["successful-test", "failed-test"])
    report = (tmp_path / "ad-kit_findings_successful-test_failed-test.html").read_text(
        encoding="utf-8"
    )
    assert "SMB-001" in report
    assert "Incomplete checks" in report and "failed-test" in report
    results.reset()
