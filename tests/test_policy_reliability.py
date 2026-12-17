import io
import subprocess
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from impacket.ldap.ldapasn1 import SearchResultEntry
from rich.console import Console

from ad_kit.checks import dns, maq, passwords
from ad_kit.commands.checks import policy, unauthenticated
from ad_kit.core import checks
from ad_kit.core.checks import CheckEvidence, append_captured_evidence, duration_to_minutes
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.findings import load_finding
from ad_kit.reporting import json as json_report
from ad_kit.reporting.html import render_html
from ad_kit.reporting.markdown import format_finding_sections


@contextmanager
def no_progress(_message):
    yield


def _policy_commentary(finding):
    return "\n\n".join((finding.commentary, finding.commentary_after_excerpts))


def _ldap_entry(dn, attributes):
    row = SearchResultEntry()
    row["objectName"] = dn
    for index, (name, values) in enumerate(attributes.items()):
        attribute = row["attributes"].getComponentType().clone()
        attribute["type"] = name
        for value_index, value in enumerate(values if isinstance(values, list) else [values]):
            data = value if isinstance(value, bytes) else str(value).encode("utf-8")
            attribute["vals"].setComponentByPosition(value_index, data)
        row["attributes"].setComponentByPosition(index, attribute)
    return row


def _domain_policy_entry(**overrides):
    attributes = {
        "minPwdLength": "14",
        "pwdHistoryLength": "5",
        "minPwdAge": "-864000000000",
        "pwdProperties": "1",
        "lockoutObservationWindow": "-18000000000",
        "lockoutDuration": "-18000000000",
        "lockoutThreshold": "5",
    }
    for key, value in overrides.items():
        if value is None:
            attributes.pop(key, None)
        else:
            attributes[key] = value
    return _ldap_entry("DC=example,DC=test", attributes)


def _pso_entry(
    *, name="Strong policy", precedence="1", applies_to=None,
    minimum_length="25", minimum_age="-864000000000", **overrides
):
    attributes = {
        "name": name,
        "msDS-PasswordSettingsPrecedence": precedence,
        "msDS-MinimumPasswordLength": minimum_length,
        "msDS-PasswordHistoryLength": "3",
        "msDS-MinimumPasswordAge": minimum_age,
        "msDS-PasswordComplexityEnabled": "TRUE",
        "msDS-PasswordReversibleEncryptionEnabled": "FALSE",
        "msDS-LockoutObservationWindow": "-18000000000",
        "msDS-LockoutThreshold": "0",
        "msDS-LockoutDuration": "-18000000000",
    }
    if applies_to:
        attributes["msDS-PSOAppliesTo"] = applies_to
    attributes.update(overrides)
    return _ldap_entry(
        f"CN={name},CN=Password Settings Container,CN=System,DC=example,DC=test",
        attributes,
    )


def _user_entry(*, sam="user", upn=None, resultant_pso=None, dn=None):
    attributes = {"sAMAccountName": sam}
    if upn is not None:
        attributes["userPrincipalName"] = upn
    if resultant_pso is not None:
        attributes["msDS-ResultantPSO"] = resultant_pso
    return _ldap_entry(dn or f"CN={sam},DC=example,DC=test", attributes)


def _patch_ldap_search(monkeypatch, rows):
    calls = []

    def search(name, dc_ip, domain, username, password, query, attributes):
        calls.append((name, dc_ip, domain, username, password, query, attributes))
        result = rows(name, query, attributes) if callable(rows) else rows
        if isinstance(result, SearchResultEntry):
            result = [result]
        return result, dc_ip

    monkeypatch.setattr(passwords, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(passwords, "authenticated_ldap_search", search)
    return calls


@pytest.fixture(autouse=True)
def stub_optional_fgpp_by_default(monkeypatch):
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "test-secret"))
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: ([], None))
    monkeypatch.setattr(policy, "resultant_password_policy", lambda *_args: None)


def test_current_command_evidence_includes_cleanup_without_replaying(
    monkeypatch, tmp_path
):
    output = io.StringIO()
    commands = []
    recorded = []
    monkeypatch.setattr(
        policy, "console",
        Console(file=output, width=200, force_terminal=True, color_system="truecolor"),
    )
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "admin-secret"))
    monkeypatch.setattr(policy, "record_findings", recorded.extend)
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(checks, "progress", no_progress)
    monkeypatch.setattr(checks, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(dns, "get_evidence_dir", checks.get_evidence_dir)
    monkeypatch.setattr(dns.secrets, "token_hex", lambda length: "f" * length)
    monkeypatch.setattr(
        dns, "authenticated_ldap_search",
        lambda *_args, **kwargs: ([
            _ldap_entry(kwargs["search_base"], {
                "dnsRecord": b"\x04\x00\x01\x00" + b"\x00" * 20 + b"\xc0\x00\x02\x01",
                "dNSTombstoned": "FALSE",
            })
        ], "dc"),
    )

    def fake_run(command, **_kwargs):
        commands.append(command)
        if "add" in command:
            result = "successfully added"
        else:
            result = "successfully removed" if "admin" in command else "remove denied"
        return subprocess.CompletedProcess(command, 0, stdout=result, stderr="")

    monkeypatch.setattr(checks.subprocess, "run", fake_run)
    policy.run_dns_checks("standard-secret")
    assert len(commands) == 3

    text = output.getvalue()
    assert "1. Creating a DNS record" in text
    assert "Standard User can create DNS records" not in text
    assert "\x1b[48;2;255;255;204m" not in text
    assert text.count("$ ") == len(commands)
    assert "successfully added" in text
    assert "successfully removed" in text
    assert "standard-secret" not in text and "admin-secret" not in text
    assert "ffffffffffffffff" not in text
    assert "[REDACTED]" in text
    assert "Record: ad-kit-ffff.example.test" in text
    assert "A values: 192.0.2.1" in text
    assert [command[-2:] for command in commands[:2]] == [
        ["ad-kit-ffff", "192.0.2.1"],
        ["ad-kit-ffff", "192.0.2.1"],
    ]
    assert text.endswith("\n") and not text.endswith("\n\n")
    assert len(recorded) == 1
    sections = format_finding_sections(recorded[0])
    assert "First, the DNS record `ad-kit-ffff.example.test` was created" in sections["Commentary"]
    assert "```bash\n$ bloodyAD" in sections["Commentary"]
    assert "Record: ad-kit-ffff.example.test\nA values: 192.0.2.1\nResult: confirmed" in (
        sections["Commentary"]
    )
    assert sections["Commentary"].index("successfully added") < (
        sections["Commentary"].index("Then, the A record")
    ) < sections["Commentary"].index("Result: confirmed")
    assert sections["Commentary"].index("Result: confirmed") < (
        sections["Commentary"].index("Removal of the temporary DNS record")
    ) < sections["Commentary"].index("remove denied")
    assert sections["Commentary"].index("remove denied") < (
        sections["Commentary"].index("removed using a Domain Administrator account")
    ) < sections["Commentary"].index("successfully removed")
    assert "standard-secret" not in sections["Commentary"]
    assert "admin-secret" not in sections["Commentary"]
    assert "Evidence" not in sections["Commentary"]
    assert "Evidence" not in sections
    html = render_html(recorded)
    assert '<pre class="commentary-excerpt"><code>$ bloodyAD' in html
    assert "<h3>Evidence</h3>" not in html
    preview = render_html(recorded).split('<details class="screenshot-preview">')[1]
    preview = preview.split("</details>")[0]
    assert "1. Creating a DNS record" in preview
    assert "2. Checking the DNS record via LDAP" in preview
    assert "successfully added" in preview and "successfully removed" in preview
    assert "standard-secret" not in preview and "admin-secret" not in preview
    creation = recorded[0].screenshot_steps[0]
    assert all(step.table is None for step in recorded[0].screenshot_steps)
    assert not creation.wrap
    assert all(step.wrap for step in recorded[0].screenshot_steps[1:])
    assert "$ bloodyAD" in creation.output
    assert "successfully added" in creation.output
    step = next(step for step in recorded[0].screenshot_steps if step.title.startswith("2."))
    assert "Record: ad-kit-ffff.example.test" in step.output
    assert "A values: 192.0.2.1\nResult: confirmed" in step.output
    assert not recorded[0].technical_details
    assert recorded[0].commentary_note_after_evidence
    assert "standard user account `user`" in sections["Commentary"]
    assert sections["Commentary"].index("was confirmed via") < (
        sections["Commentary"].index("**Note**:")
    )
    assert '<mark class="screenshot-proof">confirmed</mark>' in preview
    assert 'class="screenshot-table"' not in preview
    assert (
        '`bloodyAD` (<a href="https://github.com/CravateRouge/bloodyAD" target="_blank" '
        'rel="noopener noreferrer">source</a>)'
    ) in html


def test_maq_without_finding_does_not_display_evidence(monkeypatch, tmp_path):
    output = io.StringIO()
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    (evidence_dir / "maq-create-machine.txt").write_text("STALE", encoding="utf-8")
    monkeypatch.setattr(policy, "console", Console(file=output, width=200))
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(checks, "progress", no_progress)
    monkeypatch.setattr(checks, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(maq, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(maq, "_read_maq", lambda *_args: ("0", "Unknown"))
    monkeypatch.setattr(
        checks.subprocess, "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(
            command, 0, stdout="MachineAccountQuota: 0", stderr=""
        ),
    )
    policy.run_maq_checks("secret")
    assert "Machine Account Quota - Probe Evidence" not in output.getvalue()
    assert "Machine account quota permits machine creation" not in output.getvalue()
    assert "STALE" not in output.getvalue()


def test_dns_without_finding_does_not_display_evidence(monkeypatch, tmp_path):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=200))
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(checks, "progress", no_progress)
    monkeypatch.setattr(checks, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        checks.subprocess, "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(
            command, 0, stdout="access denied", stderr=""
        ),
    )
    policy.run_dns_checks("secret")
    assert "DNS Record Creation - Command Evidence" not in output.getvalue()
    assert "Standard User can create DNS records" not in output.getvalue()
    assert "access denied" in (tmp_path / "evidence" / "dns-record-create.txt").read_text()


def test_dns_commentary_omits_unavailable_confirmation(monkeypatch):
    findings = []
    finding = load_finding("dns_records", "DNS-001")
    finding.evidence_in_commentary = True
    finding.evidence.append("LDAP confirmation was not completed.")
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "record_findings", findings.extend)

    def check(*_args):
        append_captured_evidence([
            CheckEvidence("dns-record-create", [], "successfully added", ""),
        ])
        return {
            "dns_record_creation": True, "record_name": "test.example.test",
            "record_ip": "192.0.2.1", "record_deleted": True,
            "cleanup_method": "Standard User", "confirmation_status": "incomplete",
        }, [finding]

    monkeypatch.setattr(policy, "dns_record_creation_check", check)
    policy.run_dns_checks("secret")
    assert findings == [finding]
    assert finding.commentary_excerpts[0].output == "successfully added"
    assert "confirmation of `test.example.test`" in finding.commentary_excerpts[1].introduction
    assert "was not completed" in finding.commentary_excerpts[1].introduction
    assert not finding.commentary_excerpts[1].output
    assert "confirmed via" not in finding.commentary_excerpts[1].introduction


@pytest.mark.parametrize(
    ("confirmation", "cleanup", "admin_available", "admin_success"),
    [
        ("confirmed", "Standard User", False, False),
        ("unconfirmed", "Domain Admin Required", False, False),
        ("incomplete", "Domain Admin Required", True, False),
    ],
)
def test_dns_commentary_steps_reflect_validation_and_cleanup(
    monkeypatch, confirmation, cleanup, admin_available, admin_success
):
    findings = []
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *_args: None)
    monkeypatch.setattr(policy, "domain_admin_available", lambda: admin_available)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "admin-secret"))

    def check(*_args):
        finding = load_finding("dns_records", "DNS-001")
        finding.commentary_note_after_evidence = True
        finding.evidence_in_commentary = True
        finding.evidence = ["old summary"]
        append_captured_evidence([
            CheckEvidence("dns-record-create", ["bloodyAD", "-p", "[REDACTED]"], "added", ""),
            CheckEvidence(
                "dns-record-remove", ["bloodyAD", "-p", "[REDACTED]"], "removed or denied", ""
            ),
        ])
        return {
            "dns_record_creation": True, "record_name": "test.example.test",
            "record_ip": "192.0.2.1", "record_deleted": cleanup == "Standard User",
            "cleanup_method": cleanup, "confirmation_status": confirmation,
        }, [finding]

    def admin_cleanup(*_args):
        append_captured_evidence([
            CheckEvidence("dns-record-remove-da", ["bloodyAD", "-p", "[REDACTED]"], "denied", ""),
        ])
        return admin_success

    monkeypatch.setattr(policy, "dns_record_creation_check", check)
    monkeypatch.setattr(policy, "cleanup_test_artifact", admin_cleanup)
    policy.run_dns_checks("standard-secret")

    finding, = findings
    commentary = format_finding_sections(finding)["Commentary"]
    assert "First, the DNS record `test.example.test` was created" in commentary
    assert "```bash\n$ bloodyAD" in commentary
    assert ("was confirmed via" in commentary) == (confirmation == "confirmed")
    assert ("did not confirm the expected" in commentary) == (confirmation == "unconfirmed")
    assert ("was not completed" in commentary) == (confirmation == "incomplete")
    assert ("Finally, `bloodyAD` ([source]" in commentary) == (cleanup == "Standard User")
    if cleanup == "Standard User":
        assert "was also used to remove the temporary DNS record:" in commentary
    assert ("Manual verification and cleanup" in commentary) == (cleanup != "Standard User")
    assert ("Domain Administrator account" in commentary) == admin_available
    assert "old summary" not in commentary
    assert "standard-secret" not in commentary and "admin-secret" not in commentary
    assert json_report.integration_finding(finding)["description"].find("```bash") != -1
    html = render_html([finding])
    assert "standard-secret" not in html and "admin-secret" not in html
    url = "https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py"
    assert f"`LDAPConnection` ([source]({url}))" in commentary
    assert (
        f'`LDAPConnection` (<a href="{url}" target="_blank" '
        'rel="noopener noreferrer">source</a>)'
    ) in html


@pytest.mark.parametrize("confirmation", ["missing", "wrong address", "error", "malformed"])
def test_unconfirmed_dns_record_still_gets_cleaned_up(monkeypatch, confirmation):
    calls = []
    incomplete = []
    monkeypatch.setattr(dns.secrets, "token_hex", lambda _size: "abcd")
    monkeypatch.setattr(dns, "record_incomplete", lambda *args: incomplete.append(args))

    def run(name, _command):
        calls.append(name)
        if name == "dns-record-create":
            return "Successfully added"
        return "Successfully removed"

    monkeypatch.setattr(dns, "run_check", run)
    def confirm(*_args):
        calls.append("dns-record-confirm")
        if confirmation in {"error", "malformed"}:
            raise ValueError(confirmation)
        return False
    monkeypatch.setattr(dns, "_confirm_dns_record", confirm)
    result, findings = dns.dns_record_creation_check("dc", "example.test", "user", "secret")
    assert calls == ["dns-record-create", "dns-record-confirm", "dns-record-remove"]
    assert result["record_deleted"] and findings
    assert len(incomplete) == 1
    assert any(
        "LDAP confirmation of `ad-kit-abcd.example.test` was not completed." == entry
        if confirmation in {"error", "malformed"}
        else "LDAP did not confirm the expected A record for `ad-kit-abcd.example.test`." == entry
        for entry in findings[0].evidence
    )
    assert not any("DNS dump confirmed" in entry or "resolved to" in entry
                   for entry in findings[0].evidence)


@pytest.mark.parametrize(("dn_matches", "record", "tombstoned", "expected"), [
    (True, b"\x04\x00\x01\x00" + b"\x00" * 20 + b"\xc0\x00\x02\x01", "FALSE", True),
    (True, b"\x04\x00\x01\x00" + b"\x00" * 20 + b"\xcb\x00\x71\x01", "FALSE", False),
    (False, b"\x04\x00\x01\x00" + b"\x00" * 20 + b"\xc0\x00\x02\x01", "FALSE", None),
    (True, b"\x04\x00\x01\x00", "FALSE", None),
    (True, b"\x04\x00\x01\x00" + b"\x00" * 20 + b"\xc0\x00\x02\x01", "TRUE", None),
])
def test_dns_confirmation_targets_exact_node(monkeypatch, tmp_path, dn_matches, record,
                                             tombstoned, expected):
    calls = []
    def search(*args, **kwargs):
        calls.append((args, kwargs))
        dn = kwargs["search_base"] if dn_matches else "DC=other,DC=example,DC=test"
        return [_ldap_entry(dn, {"dnsRecord": record, "dNSTombstoned": tombstoned})], "dc"
    monkeypatch.setattr(dns, "authenticated_ldap_search", search)
    monkeypatch.setattr(dns, "get_evidence_dir", lambda: tmp_path)
    if expected is None:
        with pytest.raises(ValueError):
            dns._confirm_dns_record("dc", "example.test", "user", "pw", "ad-kit-abcd", "192.0.2.1")
    else:
        assert dns._confirm_dns_record(
            "dc", "example.test", "user", "pw", "ad-kit-abcd", "192.0.2.1"
        ) is expected
    assert calls[0][1] == {
        "search_base": "DC=ad-kit-abcd,DC=example.test,CN=MicrosoftDNS,"
                       "DC=DomainDnsZones,DC=example,DC=test",
        "scope": 0,
    }


def test_dns_confirmation_interruption_still_attempts_cleanup(monkeypatch):
    calls = []
    monkeypatch.setattr(dns.secrets, "token_hex", lambda _size: "abcd")

    def run(name, _command):
        calls.append(name)
        if name == "dns-record-create":
            return "Successfully added"
        return "Successfully removed"

    monkeypatch.setattr(dns, "run_check", run)
    def interrupt(*_args):
        calls.append("dns-record-confirm")
        raise KeyboardInterrupt
    monkeypatch.setattr(dns, "_confirm_dns_record", interrupt)
    with pytest.raises(KeyboardInterrupt):
        dns.dns_record_creation_check("dc", "example.test", "user", "secret")
    assert calls == ["dns-record-create", "dns-record-confirm", "dns-record-remove"]


def test_unknown_policy_is_not_reported_as_weak(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=120))
    _patch_ldap_search(
        monkeypatch, _domain_policy_entry(pwdProperties="invalid", minPwdLength="invalid")
    )
    parsed = passwords.password_policy_check("dc", "user", "password")
    assessed = passwords.password_policy_assessment(parsed)
    assert assessed["minimum_length"] == passwords.UNKNOWN
    assert assessed["complexity"] == passwords.UNKNOWN
    findings = []
    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "password_policy_check", lambda *_args: parsed)
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    incomplete = []
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))
    policy.run_password_policy_checks("password")
    assert findings == []
    assert "Weak default password or account lockout policy" not in output.getvalue()
    assert len(incomplete) == 1
    assert "minimum length" in incomplete[0][2]


def test_default_policy_reads_domain_object_attributes(monkeypatch):
    calls = _patch_ldap_search(monkeypatch, _domain_policy_entry())

    parsed = passwords.password_policy_check("dc", "user", "secret")

    assert parsed == {
        "minimum_length": "14",
        "password_history": "5",
        "minimum_age": "1 day",
        "complexity": "Enabled",
        "observation_window": "30 minutes",
        "lockout_duration": "30 minutes",
        "lockout_threshold": "5",
    }
    assert calls[0][0:5] == ("password-policy", "dc", "example.test", "user", "secret")
    assert calls[0][5] == (
        "(&(objectClass=domainDNS)(distinguishedName=DC=example,DC=test))"
    )
    assert calls[0][6] == [
        "minPwdLength", "pwdHistoryLength", "minPwdAge", "maxPwdAge", "pwdProperties",
        "lockoutObservationWindow", "lockoutDuration", "lockoutThreshold",
    ]


def test_mixed_policy_reports_only_known_weaknesses(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=120))
    _patch_ldap_search(
        monkeypatch,
        _domain_policy_entry(
            minPwdLength="8",
            pwdHistoryLength="invalid",
            lockoutDuration="unexpected",
        ),
    )
    parsed = passwords.password_policy_check("dc", "user", "password")
    assessed = passwords.password_policy_assessment(parsed)
    assert assessed["minimum_length"].startswith("[red]")
    assert assessed["password_history"] == passwords.UNKNOWN
    assert assessed["lockout_duration"] == passwords.UNKNOWN
    assert assessed["minimum_age"].startswith("[green]")
    assert assessed["observation_window"].startswith("[green]")
    assert duration_to_minutes("1 day 2 hours 1 minute") == 1561
    assert duration_to_minutes("1 day2 hours") is None

    findings = []
    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "password_policy_check", lambda *_args: parsed)
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    incomplete = []
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))
    policy.run_password_policy_checks("password")
    assert len(findings) == 1
    assert "Weak default password or account lockout policy" not in output.getvalue()
    assert "Minimum Length" in output.getvalue()
    assert "Minimum password length" in _policy_commentary(findings[0])
    assert "Password history" not in _policy_commentary(findings[0])
    assert "lockout duration" not in _policy_commentary(findings[0])
    assert "minimum password length" in findings[0].remediation
    assert "\n\n- " in findings[0].remediation
    assert _policy_commentary(findings[0]).count("The operator authenticated") == 1
    assert findings[0].commentary_note_after_evidence
    assert "password history" not in findings[0].remediation
    assert len(findings[0].references) == 2
    assert any("minimum-password-length" in url for url in findings[0].references)
    assert all("lockout" not in url for url in findings[0].references)
    assert "password history" in incomplete[0][2]
    assert "lockout duration" in incomplete[0][2]
    assert "minimum-password-length" in format_finding_sections(findings[0])["Remediation"]
    assert "minimum-password-length" in render_html(findings)


def test_invalid_password_policy_commentary_is_reported(monkeypatch):
    definition = policy.load_finding_definition("password_policy", "PASS-001")
    definition["settings"]["minimum_length"]["commentary"] = 123
    monkeypatch.setattr(policy, "load_finding_definition", lambda *_args: definition)
    values, _ = _assess_policy(minimum_length="8")

    with pytest.raises(ValueError, match="Invalid commentary for password policy setting"):
        _run_policy(monkeypatch, values)


@pytest.mark.parametrize("maximum_age", ["42 days", "Not Set", "unexpected", None])
def test_maximum_age_is_not_assessed_or_displayed(monkeypatch, maximum_age):
    output = io.StringIO()
    _patch_ldap_search(
        monkeypatch, _domain_policy_entry(maxPwdAge=maximum_age)
    )
    monkeypatch.setattr(policy, "console", Console(file=output, width=120))
    monkeypatch.setattr(policy, "print_section", lambda _title: None)
    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(
        policy, "record_findings", lambda _findings: pytest.fail("unexpected finding")
    )
    monkeypatch.setattr(policy, "record_incomplete", lambda *_args: pytest.fail("unexpected gap"))

    parsed = passwords.password_policy_check("dc", "user", "password")
    assert "maximum_age" not in parsed
    assert "maximum_age" not in passwords.password_policy_assessment(parsed)
    policy.run_password_policy_checks("password")
    assert "Maximum Age" not in output.getvalue()
    assert "Minimum Age" in output.getvalue()


def _assess_policy(**overrides):
    values = {
        "minimum_length": "12",
        "password_history": "5",
        "minimum_age": "1 day",
        "complexity": "Enabled",
        "observation_window": "30 minutes",
        "lockout_duration": "30 minutes",
        "lockout_threshold": "5",
    }
    values.update(overrides)
    return values, passwords.password_policy_assessment(values)


def _run_policy(monkeypatch, values):
    findings, incomplete = [], []
    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "password_policy_check", lambda *_args: values)
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(policy, "record_incomplete", lambda *args, **_kwargs: incomplete.append(args))
    policy.run_password_policy_checks("password")
    return findings, incomplete


@pytest.mark.parametrize(("history", "expected"), [
    ("4", "Although the policy remembered four previous passwords"),
    ("0", "the policy did not retain previous passwords"),
    (passwords.UNKNOWN, "The password history setting was unknown"),
])
def test_minimum_age_commentary_explains_history_in_context(monkeypatch, history, expected):
    values, _ = _assess_policy(minimum_age="0 minutes", password_history=history)
    findings, _ = _run_policy(monkeypatch, values)

    commentary = _policy_commentary(findings[0])
    assert expected in commentary
    assert "allowing users to change their password again immediately" in commentary
    if history != "0":
        assert "repeatedly change their password" in commentary
        assert "no longer in the history" in commentary
    else:
        assert "password cycling" not in commentary


def test_fine_grained_minimum_age_explains_its_own_password_history(monkeypatch):
    _patch_ldap_search(monkeypatch, [_pso_entry(
        minimum_age="0", applies_to=["CN=Staff,DC=example,DC=test"],
    )])
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy()
    findings, _ = _run_policy(monkeypatch, values)

    assert "the policy remembered three previous passwords" in _policy_commentary(findings[0])
    assert "password cycling" in _policy_commentary(findings[0])


def test_nonzero_minimum_age_does_not_claim_immediate_changes(monkeypatch):
    values, _ = _assess_policy(minimum_age="1 minute")
    findings, _ = _run_policy(monkeypatch, values)

    assert "after this short delay" in _policy_commentary(findings[0])
    assert "again immediately" not in _policy_commentary(findings[0])


@pytest.mark.parametrize("resultant_fails", [False, True])
@pytest.mark.parametrize("assigned", [False, True])
def test_policy_method_and_closing_notes_replace_query_details(
    monkeypatch, resultant_fails, assigned,
):
    values, _ = _assess_policy(minimum_age="0 minutes", password_history="4")
    groups = ["CN=Staff,DC=example,DC=test"] if assigned else None
    _patch_ldap_search(monkeypatch, [_pso_entry(name="Staff", minimum_age="0", applies_to=groups)])
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    user_identity = ascii("u:EXAMPLE\\user")
    admin_identity = ascii("u:EXAMPLE\\admin")

    def captured(name, output):
        checks.append_captured_evidence([checks.CheckEvidence(name, [], output, "")])

    def default_policy(*_args):
        captured("password-policy", "\n".join([
            "Target: dc", "Bind: authenticated NTLM/SASL; password not recorded",
            "Filter: (objectClass=domainDNS)", "Search base: DC=example,DC=test",
            f"Bind response: authenticated as {user_identity}",
            "Search response: success; 1 entries returned",
            "Object: 'DC=password,DC=test'", "  minPwdAge: '0'", "  pwdHistoryLength: '4'",
            "  maxPwdAge: '-999'", "  pwdProperties: '1'",
        ]))
        return values

    def fine_grained(*_args):
        lines = [
            "Target: dc", "Filter: (objectClass=msDS-PasswordSettings)",
            f"Bind response: authenticated as {ascii('u:admin@example.test')}",
            "Search response: success; 1 entries returned",
            "Object: 'CN=Staff,DC=example,DC=test'", "  name: 'Staff'",
            "  msDS-PasswordSettingsPrecedence: '1'", "  msDS-MinimumPasswordAge: '0'",
        ]
        if assigned:
            lines.append("  msDS-PSOAppliesTo: 'CN=Staff,DC=example,DC=test'")
        captured("password-policy-fine-grained", "\n".join(lines))
        return policies, None

    def resultant(*_args):
        captured("password-policy-resultant", "\n".join([
            "Target: dc",
            "Filter: (sAMAccountName=user)",
            f"Bind response: authenticated as {admin_identity}",
            "Error: LDAP query failed" if resultant_fails else
            "Search response: success; 1 entries returned",
            "Object: 'CN=user,DC=example,DC=test'", "  sAMAccountName: 'user'",
            "  userPrincipalName: 'user@example.test'",
        ]))
        if resultant_fails:
            raise CheckExecutionError("password-policy-resultant", [], stderr="LDAP query failed")
        return None

    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "password_policy_check", default_policy)
    monkeypatch.setattr(policy, "fine_grained_password_policies", fine_grained)
    monkeypatch.setattr(policy, "resultant_password_policy", resultant)
    findings, incomplete = [], []
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(policy, "record_incomplete", lambda *args, **_kwargs: incomplete.append(args))
    policy.run_password_policy_checks("password")

    commentary = _policy_commentary(findings[0])
    assert "Technical details" not in commentary
    assert not findings[0].technical_details
    assert "authenticated as `user`" in commentary
    assert commentary.count("Domain Administrator credentials for `admin`") == 1
    assert "u:EXAMPLE" not in commentary
    assert "Filter:" not in commentary
    assert "Search base:" not in commentary
    assert "Search response:" not in commentary
    assert "DC=password" not in commentary
    assert "the policy remembered four previous passwords" in commentary
    assert "maxPwdAge" not in commentary
    assert "sAMAccountName: `'user'`" not in commentary
    assert "userPrincipalName:" not in commentary
    assert "- name:" not in commentary
    if assigned:
        assert "applying to `CN=Staff,DC=example,DC=test`" in commentary
    else:
        assert "No assigned users or groups were reported" in commentary
    assert ("No `msDS-ResultantPSO` attribute was returned" in commentary) != resultant_fails
    assert findings[0].commentary_note_after_evidence
    if resultant_fails:
        assert "LDAP query failed" in findings[0].commentary_note
        assert "could not be determined" in findings[0].commentary_note
        assert incomplete
    report = render_html(findings)
    assert "<h4>Technical details</h4>" not in report
    assert 'href="https://github.com/fortra/impacket/' in report


def test_password_policy_screenshots_show_readable_observations_per_policy(monkeypatch):
    values, _ = _assess_policy(minimum_length="8", minimum_age="0 minutes")
    _patch_ldap_search(monkeypatch, [
        _pso_entry(name="Unassigned", minimum_age="0"),
        _pso_entry(name="Assigned", applies_to=["CN=Staff,DC=example,DC=test"]),
    ])
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")

    def captured(name):
        checks.append_captured_evidence([checks.CheckEvidence(name, [], "raw LDAP", "")])

    def default_policy(*_args):
        captured("password-policy")
        return values

    def fine_grained(*_args):
        captured("password-policy-fine-grained")
        return policies, None

    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "password_policy_check", default_policy)
    monkeypatch.setattr(policy, "fine_grained_password_policies", fine_grained)
    findings = []
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(policy, "record_incomplete", lambda *_args, **_kwargs: None)
    policy.run_password_policy_checks("password")

    default, unassigned, assigned = findings[0].screenshot_steps
    commentary = format_finding_sections(findings[0])["Commentary"]
    assert commentary.index("The operator") < commentary.index("| Setting | Value |")
    assert (
        "Domain Administrator credentials for `admin` were also used to query "
        "fine-grained password policies (FGPPs)"
    ) in findings[0].commentary
    assert findings[0].commentary.index("\n\nDomain Administrator credentials") > 0
    assert findings[0].commentary_excerpts[0].introduction == (
        "The following summaries show the captured LDAP policy results "
        "for the Default Password Policy:"
    )
    assert commentary.index("| Minimum Length | 8 characters |") < (
        commentary.index("Minimum password length was 8")
    )
    assert "Similarly, for the Assigned FGPP:" in commentary
    assert "raw LDAP" not in commentary
    assert all(not excerpt.output and excerpt.table is not None
               for excerpt in findings[0].commentary_excerpts)
    assert all(excerpt.table.columns == ("Setting", "Value")
               for excerpt in findings[0].commentary_excerpts)
    assert "secret" not in commentary
    assert "Minimum Length: 8 characters" in default.output
    assert "Minimum Age: 0 minutes" in default.output
    assert all(step.table is None and not step.wrap and step.wide
               for step in (default, unassigned, assigned))
    assert "Full evidence:" not in default.output
    assert "raw LDAP" not in default.output
    assert "ad-kit baseline" not in default.output
    assert unassigned.title == "Fine-grained password policy: Unassigned"
    assert "Lockout Threshold: 0 (lockout disabled)" in unassigned.output
    assert "Lockout Duration: 30 minutes (not applicable while lockout is disabled)" in unassigned.output
    assert "Precedence: 1" in unassigned.output
    assert "Assignments: None reported" in unassigned.output
    assert "Full evidence:" not in unassigned.output
    assert not unassigned.highlights
    assert "Reported assignments: CN=Staff,DC=example,DC=test" in assigned.output
    assert "Assignments do not establish the effective policy" in assigned.output
    preview = render_html(findings).split('<details class="screenshot-preview">')[1]
    assert preview.count("screenshot-card--probe") == 3
    assert 'class="screenshot-table"' not in preview
    assert '<mark class="screenshot-proof">8 characters</mark>' in preview
    assert 'Lockout Threshold: <mark class="screenshot-proof">0 (lockout disabled)</mark>' in preview
    assert (
        'Reported assignments: <mark class="screenshot-proof">'
        'CN=Staff,DC=example,DC=test</mark>'
    ) in preview
    assert "Full evidence:" not in preview
    report = render_html(findings)
    assert "<th>Setting</th><th>Value</th>" in report
    assert "<td>Minimum Length</td><td>8 characters</td>" in report
    description = json_report.integration_finding(findings[0])["description"]
    assert "| Setting | Value |" in description
    assert "| Minimum Length | 8 characters |" in description
    assert "```text" not in description


def test_policy_inline_samples_are_bounded_without_losing_policy_discussion(monkeypatch):
    values, _ = _assess_policy(minimum_length="8")
    policies = [
        passwords.FineGrainedPolicy(
            name=f"Policy {index}",
            settings={**values, "reversible_encryption": "Disabled"},
            assignments_seen=True,
        )
        for index in range(7)
    ]

    def default_policy(*_args):
        append_captured_evidence([CheckEvidence("password-policy", [], "raw", "")])
        return values

    def fine_grained(*_args):
        append_captured_evidence([CheckEvidence("password-policy-fine-grained", [], "raw", "")])
        return policies, None

    monkeypatch.setattr(policy, "require_session", lambda: {"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "password_policy_check", default_policy)
    monkeypatch.setattr(policy, "fine_grained_password_policies", fine_grained)
    monkeypatch.setattr(policy, "record_incomplete", lambda *_args, **_kwargs: None)
    findings = []
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    policy.run_password_policy_checks("password")

    finding, = findings
    blocks = [excerpt for excerpt in finding.commentary_excerpts if excerpt.table]
    assert len(blocks) == 6
    assert all(not excerpt.output for excerpt in blocks)
    assert [excerpt.introduction for excerpt in blocks] == [
        "The following summaries show the captured LDAP policy results "
        "for the Default Password Policy:",
        *[
            f"Similarly, for the Policy {index} FGPP:"
            for index in range(5)
        ],
    ]
    assert "remaining two policies are discussed below" in (
        finding.commentary_excerpts[-1].introduction
    )
    assert "Policy 6" in finding.commentary_after_excerpts


def test_password_policy_screenshot_preserves_unknown_and_partial_assignments(monkeypatch):
    values, _ = _assess_policy(minimum_length="8")
    _patch_ldap_search(monkeypatch, [_pso_entry(
        name="secret-policy", **{
            "msDS-PasswordComplexityEnabled": "unexpected",
            "msDS-PSOAppliesTo;range=0-1499": ["CN=secret-group,DC=example,DC=test"],
        },
    )])
    policies, incomplete = passwords.fine_grained_password_policies("dc", "admin", "secret")

    def fine_grained(*_args):
        checks.append_captured_evidence([
            checks.CheckEvidence("password-policy-fine-grained", [], "raw LDAP", "")
        ])
        return policies, incomplete

    monkeypatch.setattr(policy, "fine_grained_password_policies", fine_grained)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "secret"))
    findings, gaps = _run_policy(monkeypatch, values)

    step = findings[0].screenshot_steps[0]
    assert "secret" not in step.title + step.output
    assert "[REDACTED]-policy" in step.title
    assert "Policy enumeration: Incomplete" in step.output
    assert "Complexity: Unknown" in step.output
    assert "Reported assignments (incomplete): CN=[REDACTED]-group" in step.output
    assert (
        'Reported assignments (incomplete): <mark class="screenshot-proof">'
        'CN=[REDACTED]-group,DC=example,DC=test</mark>'
    ) in render_html(findings)
    assert gaps


def test_screenshot_identifies_resultant_policy_only_for_testing_account(monkeypatch):
    values, _ = _assess_policy(minimum_length="8")
    dn = "CN=Strong policy,CN=Password Settings Container,CN=System,DC=example,DC=test"
    _patch_ldap_search(monkeypatch, [_pso_entry(minimum_length="7")])
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")

    def fine_grained(*_args):
        checks.append_captured_evidence([
            checks.CheckEvidence("password-policy-fine-grained", [], "raw LDAP", "")
        ])
        return policies, None

    monkeypatch.setattr(policy, "fine_grained_password_policies", fine_grained)
    monkeypatch.setattr(policy, "resultant_password_policy", lambda *_args: dn)
    monkeypatch.setattr(policy, "resultant_policy_name", lambda *_args: "Strong policy")
    findings, _ = _run_policy(monkeypatch, values)

    step = findings[0].screenshot_steps[0]
    output = step.output
    assert "Assignments: None reported" in output
    assert "Resultant policy for testing account: user" in output
    assert "Resultant evidence:" not in output
    commentary = _policy_commentary(findings[0])
    assert (
        "A fine-grained password policy (FGPP) named `Strong policy` was the resultant policy "
        "for testing account `user`, although no assigned users or groups were reported."
    ) in commentary
    assert "\n\nThe policy contained the following " in commentary
    assert "Minimum password length was 7 characters;" in commentary


@pytest.mark.parametrize(("account", "attribute", "escaped"), [
    ("EXAMPLE\\us*er", "sAMAccountName", r"us\2aer"),
    ("user@example.test", "userPrincipalName", "user@example.test"),
])
def test_resultant_policy_query_identifies_user_and_escapes_filter(
    monkeypatch, account, attribute, escaped
):
    expected_account = account.rsplit("\\", 1)[-1]
    dn = "CN=Policy,CN=Password Settings Container,CN=System,DC=example,DC=test"
    calls = _patch_ldap_search(
        monkeypatch, [_user_entry(sam=expected_account, upn=expected_account, resultant_pso=dn)]
    )
    assert passwords.resultant_password_policy("dc", "admin", "secret", account) == dn
    assert f"({attribute}={escaped})" in calls[0][5]
    assert calls[0][0:5] == (
        "password-policy-resultant", "dc", "example.test", "admin", "secret",
    )


@pytest.mark.parametrize("output", [
    [],
    [_user_entry(sam="other")],
    [_user_entry(sam="user", resultant_pso=["CN=one,DC=example", "CN=two,DC=example"])],
    [_user_entry(sam="user"), _user_entry(sam="user", dn="CN=other,DC=example")],
])
def test_resultant_policy_query_rejects_unverified_results(monkeypatch, output):
    _patch_ldap_search(monkeypatch, output)
    with pytest.raises(CheckExecutionError):
        passwords.resultant_password_policy("dc", "admin", "secret", "user")


def test_resultant_policy_query_presumes_default_only_for_identified_user(monkeypatch):
    _patch_ldap_search(monkeypatch, [_user_entry(sam="USER")])
    assert passwords.resultant_password_policy("dc", "admin", "secret", "user") is None


def test_resultant_policy_matches_full_dn_and_rejects_duplicate_names(monkeypatch):
    first = "CN=Policy,CN=Password Settings Container,CN=System,DC=example"
    other = "CN=Policy,OU=Other,DC=example"
    _patch_ldap_search(
        monkeypatch, [_ldap_entry(first, {"name": "Policy"})],
    )
    assert passwords.resultant_policy_name("dc", "admin", "secret", first.lower()) == "Policy"
    _patch_ldap_search(
        monkeypatch,
        [_ldap_entry(first, {"name": "Policy"}), _ldap_entry(other, {"name": "Policy"})],
    )
    with pytest.raises(CheckExecutionError):
        passwords.resultant_policy_name("dc", "admin", "secret", first)


def test_resultant_policy_is_reported_even_when_assignments_were_not_returned(monkeypatch):
    output = io.StringIO()
    calls = []
    dn = "CN=Strong policy,CN=Password Settings Container,CN=System,DC=example,DC=test"

    def rows(name, _query, _attributes):
        calls.append(name)
        if name == "password-policy-fine-grained":
            return [_pso_entry()]
        if name == "password-policy-resultant":
            return [_user_entry(resultant_pso=dn)]
        if name == "password-policy-resultant-pso":
            return [_ldap_entry(dn, {"name": "Strong policy"})]
        pytest.fail(f"Unexpected check: {name}")

    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    _patch_ldap_search(monkeypatch, rows)
    monkeypatch.setattr(policy, "fine_grained_password_policies", passwords.fine_grained_password_policies)
    monkeypatch.setattr(policy, "resultant_password_policy", passwords.resultant_password_policy)
    monkeypatch.setattr(policy, "resultant_policy_name", passwords.resultant_policy_name)
    values, _ = _assess_policy(minimum_age="None")

    findings, incomplete = _run_policy(monkeypatch, values)

    assert not incomplete
    assert (
        "┘\n[!] Fine-grained password policy 'Strong policy' is the effective"
        in output.getvalue()
    )
    assert output.getvalue().index("Fine-Grained Password Policy: Strong policy") < (
        output.getvalue().index("Fine-grained password policy 'Strong policy' is the effective")
    )
    assert "resultant policy for testing account `user`" in _policy_commentary(findings[0])
    assert "minimum age (at least one day)" in _policy_commentary(findings[0])
    assert "lockout threshold was 0" in _policy_commentary(findings[0])
    assert "not identified as applying to standard users" not in _policy_commentary(findings[0])
    assert "resultant policy for testing account" in render_html(findings)
    assert calls == [
        "password-policy-fine-grained", "password-policy-resultant",
        "password-policy-resultant-pso",
    ]


def test_default_policy_presumption_stays_in_console_when_no_fgpp_exists(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert "No `msDS-ResultantPSO` attribute was returned for testing account `user`" not in (
        _policy_commentary(findings[0])
    )
    assert "default domain password policy applied to that account" not in (
        _policy_commentary(findings[0])
    )
    assert not findings[0].commentary_note
    commentary = format_finding_sections(findings[0])["Commentary"]
    assert "No password-guessing or lockout testing" not in commentary
    assert "**Note**:" not in commentary
    assert "No msDS-ResultantPSO attribute was returned for Standard User 'user';" in (
        output.getvalue()
    )
    assert "the default domain password policy is used for this assessment." in output.getvalue()
    assert "presumed" not in output.getvalue()


@pytest.mark.parametrize("error", [None, "LDAP enumeration was incomplete"])
def test_empty_fgpp_commentary_is_omitted_only_after_successful_enumeration(monkeypatch, error):
    def empty_policies(*_args):
        append_captured_evidence([
            CheckEvidence(
                "password-policy-fine-grained", [],
                "No fine-grained password policies were returned.", "",
            ),
        ])
        return [], error

    monkeypatch.setattr(policy, "fine_grained_password_policies", empty_policies)
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)
    finding, = findings
    commentary = format_finding_sections(finding)["Commentary"]

    assert "No fine-grained password policies were returned." not in commentary
    assert ("Domain Administrator credentials" in commentary) == bool(error)
    assert ("for fine-grained password policies:" in commentary) == bool(error)
    assert ("enumeration was incomplete." in commentary) == bool(error)
    assert bool(incomplete) == bool(error)
    assert "Minimum password age was zero days" in commentary
    assert "setting that does not align with best security practices:" in commentary
    assert "default domain password policy applied to that account" not in commentary


def test_missing_resultant_policy_qualifies_expected_assignment(monkeypatch):
    _patch_ldap_search(
        monkeypatch, [_pso_entry(applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"])],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(minimum_age="None")

    findings, _ = _run_policy(monkeypatch, values)

    assert "default domain password policy applied to that account" in (
        _policy_commentary(findings[0])
    )
    assert "If a fine-grained policy is expected for this account" in _policy_commentary(findings[0])


def test_failed_resultant_query_is_unknown_not_default(monkeypatch):
    def fail(*_args):
        raise CheckExecutionError("password-policy-resultant", [], stderr="LDAP query failed")

    monkeypatch.setattr(policy, "resultant_password_policy", fail)
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)
    assert any("LDAP query failed" in entry[2] for entry in incomplete)
    assert "could not be determined" in findings[0].commentary_note
    assert "default domain password policy is used for this assessment" not in _policy_commentary(findings[0])


def test_unmatched_resultant_pso_is_not_assumed_to_be_default(monkeypatch):
    def fail(*_args):
        raise CheckExecutionError("password-policy-resultant-pso", [], stderr="No matching policy")

    monkeypatch.setattr(policy, "resultant_password_policy", lambda *_args: "CN=Missing,DC=example")
    monkeypatch.setattr(policy, "resultant_policy_name", fail)
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)
    assert any("No matching policy" in entry[2] for entry in incomplete)
    assert "CN=Missing,DC=example" in _policy_commentary(findings[0])
    assert "settings could not be matched" in _policy_commentary(findings[0])
    assert "default domain password policy is used for this assessment" not in _policy_commentary(findings[0])


def test_fine_grained_policy_parser_reads_ldap_attributes(monkeypatch):
    calls = _patch_ldap_search(
        monkeypatch, [_pso_entry(applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"])],
    )
    policies, incomplete = passwords.fine_grained_password_policies("dc", "admin", "secret")
    assert incomplete is None
    assert policies[0].name == "Strong policy"
    assert policies[0].applies_to == ["CN=Domain Users,CN=Users,DC=example,DC=test"]
    assert policies[0].precedence == "1"
    assert policies[0].settings["minimum_age"] == "1 day"
    assert policies[0].settings["complexity"] == "Enabled"
    assert policies[0].settings["reversible_encryption"] == "Disabled"
    assert calls[0][:5] == (
        "password-policy-fine-grained", "dc", "example.test", "admin", "secret",
    )
    assert calls[0][5] == "(objectClass=msDS-PasswordSettings)"
    assert "msDS-PSOAppliesTo" in calls[0][6]


def test_multiple_fine_grained_policies_keep_their_own_assignments(monkeypatch):
    _patch_ldap_search(
        monkeypatch,
        [
            _pso_entry(applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"]),
            _pso_entry(
                name="Admin policy",
                applies_to=["CN=Administrators,CN=Users,DC=example,DC=test"],
                minimum_length="8",
            ),
        ],
    )

    policies, incomplete = passwords.fine_grained_password_policies("dc", "admin", "secret")

    assert incomplete is None
    assert [p.name for p in policies] == ["Strong policy", "Admin policy"]
    assert policies[0].applies_to == ["CN=Domain Users,CN=Users,DC=example,DC=test"]
    assert policies[1].applies_to == ["CN=Administrators,CN=Users,DC=example,DC=test"]
    assert policies[1].settings["minimum_length"] == "8"


@pytest.mark.parametrize(("minimum_age", "display", "assessment"), [
    ("-600000000", "1 minute", "Too Short"),
    ("0", "0 minutes", "Not Set"),
])
def test_fine_grained_policy_table_shows_values_and_assessments(
    monkeypatch, minimum_age, display, assessment
):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    _patch_ldap_search(monkeypatch, [_pso_entry(minimum_age=minimum_age)])
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    policies[0].name = "25 Charater Password"
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy()
    _run_policy(monkeypatch, values)

    assert output.getvalue().rfind("└") < output.getvalue().index(
        "No msDS-ResultantPSO attribute was returned"
    )
    pso_table = output.getvalue().split("Fine-Grained Password Policy: 25 Charater Password")[1]
    rows = {line.split("│")[1].strip(): line for line in pso_table.splitlines() if "│" in line}
    for label, value, assessment in (
        ("Minimum Length", "25", "OK"),
        ("Password History", "3", "OK"),
        ("Minimum Age", display, assessment),
        ("Complexity", "Enabled", "OK"),
        ("Observation Window", "30 minutes", "Not applicable"),
        ("Lockout Threshold", "0", "Too Permissive"),
        ("Lockout Duration", "30 minutes", "Not applicable"),
        ("Reversible Encryption", "Disabled", "Disabled"),
        ("Applies To", "Not reported", ""),
        ("Precedence", "1", ""),
    ):
        assert value in rows[label]
        assert assessment in rows[label]


def test_each_fine_grained_policy_has_a_separate_table(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    _patch_ldap_search(
        monkeypatch,
        [
            _pso_entry(applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"]),
            _pso_entry(name="Admin policy", minimum_length="8"),
        ],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    policies[1].settings["complexity"] = passwords.UNKNOWN
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy()
    _, incomplete = _run_policy(monkeypatch, values)

    first_table = output.getvalue().split("Fine-Grained Password Policy: Strong policy")[1]
    first_table, second_table = first_table.split("Fine-Grained Password Policy: Admin policy")
    assert "CN=Domain Users,CN=Users,DC=example,DC=test" in first_table
    assert "25" in first_table and "Too Short" not in first_table
    assert "Too Short" in second_table and "Unknown" in second_table
    assert any("complexity" in entry[2] for entry in incomplete)


@pytest.mark.parametrize("rows", [
    [_pso_entry(), _pso_entry()],
    [_pso_entry(precedence="invalid")],
    [_pso_entry(**{"msDS-PSOAppliesTo;range=0-1499": ["CN=Group,DC=example,DC=test"]})],
])
def test_unverified_fine_grained_policy_enumeration_is_incomplete(monkeypatch, rows):
    _patch_ldap_search(monkeypatch, rows)
    _, incomplete = passwords.fine_grained_password_policies("dc", "admin", "secret")
    assert incomplete is not None
    assert "could not be verified" in incomplete


def test_partial_assignment_range_preserves_observed_assignments(monkeypatch):
    group = "CN=Group,DC=example,DC=test"
    _patch_ldap_search(monkeypatch, [_pso_entry(
        minimum_length="8", **{"msDS-PSOAppliesTo;range=0-1499": [group]},
    )])
    policies, error = passwords.fine_grained_password_policies("dc", "admin", "secret")
    assert policies[0].applies_to == [group]
    assert not policies[0].assignments_seen
    assert error
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, error))
    values, _ = _assess_policy()
    findings, incomplete = _run_policy(monkeypatch, values)
    assert group in _policy_commentary(findings[0])
    assert incomplete


def test_fine_grained_policy_context_and_weaknesses_are_reported(monkeypatch):
    _patch_ldap_search(
        monkeypatch,
        [_pso_entry(applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"])],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(minimum_age="None")

    findings, incomplete = _run_policy(monkeypatch, values)

    assert not incomplete
    finding = findings[0]
    assert "Minimum password age was zero days" in _policy_commentary(finding)
    assert "CN=Domain Users,CN=Users,DC=example,DC=test" in _policy_commentary(finding)
    assert "minimum age (at least one day)" in _policy_commentary(finding)
    assert "these settings address the corresponding default-policy weaknesses" in _policy_commentary(finding)
    assert "lockout threshold was 0, disabling account lockout" in _policy_commentary(finding)
    assert "effective policy for every account" in finding.commentary_note
    assert "**Note**:" in format_finding_sections(finding)["Commentary"]
    assert "<strong>Note</strong>:" in render_html([finding])
    assert "minimum password age" in finding.remediation
    assert "enabling account lockout" in finding.remediation
    assert "verify the resultant policy for affected accounts" in finding.remediation
    assert finding.remediation.startswith(
        "Review the default domain and affected fine-grained password policies against "
    )
    assert len(finding.references) == len(set(finding.references))


def test_weak_unassigned_fine_grained_policy_does_not_create_finding(monkeypatch):
    _patch_ldap_search(
        monkeypatch, [_pso_entry(minimum_length="8", **{
            "msDS-PasswordReversibleEncryptionEnabled": "TRUE",
        })],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy()
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert not findings


def test_unassigned_policy_is_not_reported_as_mitigating_default_weakness(monkeypatch):
    _patch_ldap_search(
        monkeypatch, [_pso_entry(minimum_length="8", minimum_age="0")],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(minimum_age="None")

    findings, incomplete = _run_policy(monkeypatch, values)

    assert not incomplete
    commentary = _policy_commentary(findings[0])
    assert "No assigned users or groups were reported" in commentary
    assert "not identified as applying to standard users" in commentary
    assert "cannot be considered to address the identified default-policy weakness." in commentary
    paragraph = next(
        paragraph for paragraph in commentary.split("\n\n")
        if "No assigned users or groups were reported" in paragraph
    )
    assert "No `msDS-ResultantPSO` attribute was returned for testing account `user`" in paragraph
    assert "default domain password policy applied to that account" in paragraph
    assert "confirmed" not in paragraph
    assert "precedence" not in commentary
    assert "Verify" not in commentary
    assert "minimum age (at least one day)" not in commentary
    assert "these settings address" not in commentary
    assert "The minimum password age was less than one day" not in commentary
    assert "Minimum password length was 8" not in commentary
    assert "The account lockout threshold was 0" not in commentary
    assert "enabling account lockout" not in findings[0].remediation
    assert "not identified as applying to standard users" in render_html(findings)


def test_resultant_context_is_reported_once_for_multiple_fine_grained_policies(monkeypatch):
    _patch_ldap_search(
        monkeypatch, [_pso_entry(), _pso_entry(name="Other policy")],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(minimum_age="None")

    findings, incomplete = _run_policy(monkeypatch, values)

    assert not incomplete
    commentary = _policy_commentary(findings[0])
    assert commentary.count("No `msDS-ResultantPSO` attribute") == 1
    paragraphs = commentary.split("\n\n")
    first_policy = next(part for part in paragraphs if "fine-grained policy `Strong policy`" in part)
    second_policy = next(part for part in paragraphs if "fine-grained policy `Other policy`" in part)
    assert "testing account `user`" in first_policy
    assert "testing account `user`" not in second_policy


@pytest.mark.parametrize("subject", [
    "CN=Domain Users,CN=Users,DC=example,DC=test",
    "CN=Authenticated Users,CN=Users,DC=example,DC=test",
])
def test_assigned_policy_reports_only_mitigated_default_settings(monkeypatch, subject):
    _patch_ldap_search(monkeypatch, [_pso_entry(applies_to=[subject])])
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(minimum_age="None", lockout_threshold="0")

    findings, incomplete = _run_policy(monkeypatch, values)

    assert not incomplete
    commentary = _policy_commentary(findings[0])
    assert subject in commentary
    assert "minimum age (at least one day)" in commentary
    assert "for accounts governed by this policy" in commentary
    assert "The policy contained the following setting" in commentary
    assert "lockout threshold was 0, disabling account lockout" in commentary
    assert "lockout threshold: " not in commentary
    assert "policy precedence" in findings[0].commentary_note


@pytest.mark.parametrize("minimum_age", ["-600000000", "invalid"])
def test_assigned_policy_does_not_claim_unverified_or_weak_settings_are_fixed(
    monkeypatch, minimum_age
):
    _patch_ldap_search(
        monkeypatch,
        [_pso_entry(
            applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"],
            minimum_age=minimum_age,
        )],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    if minimum_age == "-600000000":
        assert passwords.password_policy_assessment(policies[0].settings)["minimum_age"].startswith(
            "[red]"
        )
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)

    assert "did not confirm that this policy addresses" in _policy_commentary(findings[0])
    assert "these settings address" not in _policy_commentary(findings[0])
    if minimum_age == "invalid":
        assert any("minimum age" in entry[2] for entry in incomplete)


def test_not_applicable_pso_setting_does_not_mitigate_default_weakness(monkeypatch):
    _patch_ldap_search(
        monkeypatch, [_pso_entry(applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"])],
    )
    policies, _ = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, None))
    values, _ = _assess_policy(observation_window="1 minute")

    findings, _ = _run_policy(monkeypatch, values)

    assert "did not confirm that this policy addresses" in _policy_commentary(findings[0])
    assert "these settings address" not in _policy_commentary(findings[0])


def test_zero_pso_minimum_age_is_reported_as_exact_value(monkeypatch):
    _patch_ldap_search(monkeypatch, [_pso_entry(
        minimum_age="0", applies_to=["CN=Users,DC=example,DC=test"],
    )])
    policies, error = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(policy, "fine_grained_password_policies", lambda *_args: (policies, error))
    values, _ = _assess_policy()
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert "Minimum password age was zero days" in _policy_commentary(findings[0])
    assert findings[0].remediation.startswith(
        "Review the affected fine-grained password policies against "
    )


def test_skipped_fine_grained_check_is_reported_as_incomplete(monkeypatch):
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(
        policy, "authenticate_domain_admin", lambda: pytest.fail("unexpected administrator prompt")
    )
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)
    assert "not fully assessed" in findings[0].commentary_note
    assert "not assessed" in incomplete[0][2]


def test_declined_policy_prompt_is_separated_from_following_smb_progress(monkeypatch, tmp_path):
    output = io.StringIO()
    console = Console(file=output, width=200)
    monkeypatch.setattr(policy, "console", console)
    monkeypatch.setattr(
        policy.typer, "confirm",
        lambda message, **_kwargs: (console.print(f"{message} [y/N]:", markup=False) or False),
    )
    values, _ = _assess_policy()
    _run_policy(monkeypatch, values)
    assert "\n\nAssess fine-grained password policies" in output.getvalue()

    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(
        unauthenticated, "progress",
        lambda message: (console.print(f"PROGRESS: {message}") or no_progress(message)),
    )
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "_check_share_access", lambda *_args: [])
    monkeypatch.setattr(unauthenticated, "smb_configuration_check", lambda *_args, **_kwargs: {
        "host": "DC", "signing": "[green]✓ Enabled[/green]",
        "smbv1": "[green]✓ Disabled[/green]", "null_auth": False, "guest_auth": False,
        "anonymous_shares": 0, "anonymous_users": 0, "anonymous_incomplete": [],
    })
    unauthenticated.run_smb_checks("secret")
    assert (
        "Assess fine-grained password policies using Domain Administrator credentials? [y/N]:\n"
        "\nPROGRESS: Checking SMB configuration for Domain Controllers..."
    ) in output.getvalue()


def test_accepted_policy_prompt_is_separated_from_administrator_prompt(monkeypatch):
    output = io.StringIO()
    console = Console(file=output, width=200)
    monkeypatch.setattr(policy, "console", console)
    monkeypatch.setattr(
        policy.typer, "confirm",
        lambda message, **_kwargs: (console.print(f"{message} [y/N]: y", markup=False) or True),
    )
    monkeypatch.setattr(
        policy, "authenticate_domain_admin",
        lambda: (console.print("Administrator credentials:") or ("admin", "secret")),
    )
    values, _ = _assess_policy()
    _run_policy(monkeypatch, values)
    assert (
        "Assess fine-grained password policies using Domain Administrator credentials? [y/N]: y\n"
        "\nAdministrator credentials:"
    ) in output.getvalue()


def test_failed_fine_grained_query_preserves_default_finding(monkeypatch):
    def fail(*_args):
        raise CheckExecutionError("password-policy-fine-grained", [], returncode=1)

    monkeypatch.setattr(policy, "fine_grained_password_policies", fail)
    values, _ = _assess_policy(minimum_age="None")
    findings, incomplete = _run_policy(monkeypatch, values)

    assert "Minimum password age was zero days" in _policy_commentary(findings[0])
    assert "not fully assessed" in findings[0].commentary_note
    assert "password-policy-fine-grained" in incomplete[0][2]


def test_partial_fine_grained_output_reports_known_weaknesses(monkeypatch):
    _patch_ldap_search(
        monkeypatch,
        [
            _pso_entry(
                minimum_length="8",
                applies_to=["CN=Other Group,CN=Users,DC=example,DC=test"],
            ),
            _pso_entry(name="Unverified", precedence="invalid"),
        ],
    )
    policies, error = passwords.fine_grained_password_policies("dc", "admin", "secret")
    monkeypatch.setattr(
        policy, "fine_grained_password_policies", lambda *_args: (policies, error)
    )
    values, _ = _assess_policy()
    findings, incomplete = _run_policy(monkeypatch, values)

    assert "Minimum password length was 8 characters" in _policy_commentary(findings[0])
    assert "CN=Other Group,CN=Users,DC=example,DC=test" in _policy_commentary(findings[0])
    assert "not fully assessed" in findings[0].commentary_note
    assert "could not be verified" in incomplete[0][2]


def test_fine_grained_rounded_intervals_do_not_imply_precise_values(monkeypatch):
    _patch_ldap_search(
        monkeypatch,
        [_pso_entry(
            minimum_age="-600000000",
            applies_to=["CN=Domain Users,CN=Users,DC=example,DC=test"],
            **{
                "msDS-LockoutThreshold": "5",
                "msDS-LockoutDuration": "0",
                "msDS-LockoutObservationWindow": "0",
            },
        )],
    )
    policies, error = passwords.fine_grained_password_policies("dc", "admin", "secret")
    assert error is None
    assert policies[0].settings["lockout_duration"] == passwords.UNKNOWN
    assert policies[0].settings["minimum_age"] == "1 minute"
    assert passwords.password_policy_assessment(policies[0].settings)["minimum_age"].startswith(
        "[red]"
    )
    monkeypatch.setattr(
        policy, "fine_grained_password_policies", lambda *_args: (policies, error)
    )
    values, _ = _assess_policy()
    findings, incomplete = _run_policy(monkeypatch, values)

    assert "lockout observation window was less than one minute" in _policy_commentary(findings[0])
    assert "NetExec" not in _policy_commentary(findings[0])
    assert any("lockout duration" in entry[2] for entry in incomplete)
    assert "manual unlock" not in _policy_commentary(findings[0])


@pytest.mark.parametrize(("value", "word"), [("0", "passwords"), ("1", "password")])
def test_password_history_report_uses_correct_form(monkeypatch, value, word):
    values, _ = _assess_policy(password_history=value)
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    count_word = {"0": "0", "1": "one"}[value]
    expected = f"Password history retained {count_word} previous {word},"
    assert expected in _policy_commentary(findings[0])
    assert expected in render_html(findings)


@pytest.mark.parametrize(("value", "word"), [
    ("0", "characters"), ("1", "character"), ("7", "characters"),
])
def test_minimum_length_report_uses_correct_form(monkeypatch, value, word):
    values, _ = _assess_policy(minimum_length=value)
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert f"Minimum password length was {value} {word};" in _policy_commentary(findings[0])
    assert findings[0].remediation.startswith("Review the default domain password policy against ")


def test_multiple_weak_settings_get_only_relevant_guidance_and_deduplicated_references(monkeypatch):
    values, _ = _assess_policy(minimum_length="8", complexity="Disabled")
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert len(findings) == 1
    finding = findings[0]
    assert "Minimum password length was 8" in _policy_commentary(finding)
    assert "complexity requirement was Disabled" in _policy_commentary(finding)
    assert "blocklists" in finding.remediation
    assert "lockout threshold" not in finding.remediation
    assert len(finding.references) == len(set(finding.references)) == 3


def test_zero_lockout_threshold_does_not_flag_inactive_settings(monkeypatch):
    values, assessed = _assess_policy(
        lockout_threshold="0", lockout_duration="0 minutes", observation_window="0 minutes",
    )
    assert "Not applicable" in assessed["lockout_duration"]
    assert "Not applicable" in assessed["observation_window"]
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert len(findings) == 1
    assert "disabling account lockout" in _policy_commentary(findings[0])
    assert "lockout duration" not in _policy_commentary(findings[0])
    assert "observation window" not in findings[0].remediation


def test_manual_unlock_is_not_automatically_weak(monkeypatch):
    values, assessed = _assess_policy(lockout_duration="0 minutes")
    assert "Manual unlock" in assessed["lockout_duration"]
    findings, incomplete = _run_policy(monkeypatch, values)
    assert findings == []
    assert incomplete == []


@pytest.mark.parametrize(
    ("duration", "threshold", "expected"),
    [
        ("30 minutes", "5", "30 minutes"),
        ("Not Set", "0", "Until manually unlocked"),
        ("Not Set", "00", "Until manually unlocked"),
    ],
)
def test_direct_ldap_lockout_duration_is_parsed(monkeypatch, duration, threshold, expected):
    raw_duration = (
        passwords.MANUAL_UNLOCK_LDAP if duration == "Not Set"
        else "-18000000000"
    )
    _patch_ldap_search(
        monkeypatch,
        _domain_policy_entry(lockoutDuration=raw_duration, lockoutThreshold=threshold),
    )
    parsed = passwords.password_policy_check("dc", "user", "password")
    assert parsed["lockout_duration"] == expected
    assert parsed["lockout_threshold"] == threshold


def test_manual_unlock_sentinel_is_reported_from_ldap(monkeypatch):
    output = io.StringIO()
    _patch_ldap_search(
        monkeypatch,
        _domain_policy_entry(lockoutDuration=passwords.MANUAL_UNLOCK_LDAP),
    )
    parsed = passwords.password_policy_check("dc", "user", "password")
    assert parsed["lockout_duration"] == passwords.MANUAL_UNLOCK
    _, assessed = _assess_policy(**parsed)
    assert assessed["lockout_duration"] == "[green]✓ Manual unlock[/green]"

    monkeypatch.setattr(policy, "password_policy_check", lambda *_args: parsed)
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "console", Console(file=output, width=200))
    monkeypatch.setattr(policy, "print_section", lambda _title: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "record_findings", lambda _items: pytest.fail("unexpected finding"))
    monkeypatch.setattr(policy, "record_incomplete", lambda *_args: pytest.fail("unexpected gap"))
    policy.run_password_policy_checks("test-secret")
    assert "Until manually unlocked" in output.getvalue()
    assert "Manual unlock" in output.getvalue()


@pytest.mark.parametrize("duration,threshold", [
    (None, "5"),
    ("invalid", "5"),
    ("9223372036854775808", "5"),
    ("-1", "5"),
])
def test_unknown_lockout_duration_stays_unknown_and_incomplete(
    monkeypatch, duration, threshold
):
    _patch_ldap_search(
        monkeypatch,
        _domain_policy_entry(lockoutDuration=duration, lockoutThreshold=threshold),
    )
    parsed = passwords.password_policy_check("dc", "user", "password")
    assert parsed["lockout_duration"] == passwords.UNKNOWN
    values, _ = _assess_policy(**parsed)
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not findings
    assert len(incomplete) == 1
    assert "lockout duration" in incomplete[0][2]


def test_minimum_age_below_baseline_reports_actual_value(monkeypatch):
    values, assessed = _assess_policy(minimum_age="30 minutes")
    assert assessed["minimum_age"].startswith("[red]")
    findings, _ = _run_policy(monkeypatch, values)
    assert "Minimum password age was less than one day" in _policy_commentary(findings[0])
    assert any("minimum-password-age" in url for url in findings[0].references)


@pytest.mark.parametrize(
    ("setting", "value", "commentary", "reference"),
    [
        ("password_history", "1", "Password history retained one", "enforce-password-history"),
        (
            "observation_window", "1 minute", "observation window was one minute",
            "reset-account-lockout-counter-after",
        ),
        ("observation_window", "10 minutes", "observation window was 10 minutes", "reset-account-lockout-counter-after"),
        ("lockout_duration", "10 minutes", "lockout duration was 10 minutes", "account-lockout-duration"),
        ("lockout_threshold", "11", "lockout threshold was 11", "account-lockout-threshold"),
    ],
)
def test_each_weak_setting_has_specific_guidance(monkeypatch, setting, value, commentary, reference):
    values, _ = _assess_policy(**{setting: value})
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not incomplete
    assert len(findings) == 1
    assert commentary in _policy_commentary(findings[0])
    assert any(reference in url for url in findings[0].references)


def test_unknown_lockout_threshold_does_not_assume_lockout_is_enabled(monkeypatch):
    values, assessed = _assess_policy(
        lockout_threshold="Unknown", lockout_duration="10 minutes", observation_window="10 minutes",
    )
    assert assessed["lockout_threshold"] == passwords.UNKNOWN
    assert assessed["lockout_duration"] == passwords.UNKNOWN
    assert assessed["observation_window"] == passwords.UNKNOWN
    findings, incomplete = _run_policy(monkeypatch, values)
    assert not findings
    assert len(incomplete) == 1
    assert all(setting in incomplete[0][2] for setting in (
        "lockout threshold", "lockout duration", "observation window",
    ))


@pytest.mark.parametrize("remove_output", ["error", "unconfirmed"])
def test_dns_unconfirmed_cleanup_warns(monkeypatch, remove_output):
    monkeypatch.setattr(dns.secrets, "token_hex", lambda _size: "abcd")
    monkeypatch.setattr(dns, "_confirm_dns_record", lambda *_args: True)
    monkeypatch.setattr(
        dns, "load_finding", lambda *_args: SimpleNamespace(commentary="", evidence=[])
    )
    warnings = []
    monkeypatch.setattr(dns, "warn_test_artifact_remaining", lambda *args: warnings.append(args))

    def run(name, _command):
        if name == "dns-record-create":
            return "Successfully added"
        if remove_output == "error":
            raise CheckExecutionError(name, [], stderr="failed")
        return "unexpected output"

    monkeypatch.setattr(dns, "run_check", run)
    if remove_output == "error":
        with pytest.raises(CheckExecutionError):
            dns.dns_record_creation_check("dc", "example.test", "user", "password")
    else:
        results, _ = dns.dns_record_creation_check("dc", "example.test", "user", "password")
        assert results["cleanup_method"] == "Domain Admin Required"
    assert warnings == [("DNS record", "ad-kit-abcd.example.test", "dns-record-create")]


def test_warning_contains_evidence_without_password(monkeypatch):
    from ad_kit.core import checks
    warnings = []
    monkeypatch.setattr(checks, "print_warning", warnings.append)
    checks.warn_test_artifact_remaining("machine account", "ADKIT-TEST$", "maq-create-machine")
    assert "ADKIT-TEST$" in warnings[0]
    assert "maq-create-machine.txt" in warnings[0]
    assert "password" not in warnings[0].lower()


@pytest.mark.parametrize("kind", ["machine", "dns"])
@pytest.mark.parametrize("cleanup", ["error", "unconfirmed"])
def test_admin_cleanup_failure_warns(monkeypatch, kind, cleanup):
    session = {"dc_ip": "dc", "domain": "example.test", "standard_user": "user"}
    findings = []
    monkeypatch.setattr(policy, "require_session", lambda: session)
    monkeypatch.setattr(policy, "progress", no_progress)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "secret"))
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(
        policy, "load_finding", lambda *_args: SimpleNamespace(commentary="", evidence=[])
    )
    warnings = []
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *args: warnings.append(args))

    def cleanup_artifact(name, *_args):
        if cleanup == "error":
            raise CheckExecutionError(name, [], stderr="failed")
        return False

    monkeypatch.setattr(policy, "cleanup_test_artifact", cleanup_artifact)
    monkeypatch.setattr(policy, "delete_machine_account", cleanup_artifact)
    if kind == "machine":
        results = {
            "machine_account_quota": "10", "machine_join_group": "users",
            "machine_created": True, "machine_authenticated": True,
            "machine_deleted": False, "cleanup_method": "Domain Admin Required",
            "machine_name": "ADKIT-TEST", "machine_password": "secret",
        }
        monkeypatch.setattr(policy, "maq_check", lambda *_args: results)
        run = policy.run_maq_checks
        expected = ("machine account", "ADKIT-TEST$", "maq-create-machine")
    else:
        results = {
            "dns_record_creation": True, "record_name": "ad-kit-test.example.test",
            "record_ip": "192.0.2.1", "record_deleted": False,
            "cleanup_method": "Domain Admin Required",
        }
        monkeypatch.setattr(policy, "dns_record_creation_check", lambda *_args: (results, []))
        run = policy.run_dns_checks
        expected = ("DNS record", "ad-kit-test.example.test", "dns-record-create")

    if cleanup == "error" and kind == "dns":
        with pytest.raises(CheckExecutionError):
            run("password")
    else:
        run("password")
        assert results["cleanup_method"] == "Manual Intervention Required"
        if kind == "machine":
            paragraphs = [item.introduction for item in findings[0].commentary_excerpts]
            assert any("using the standard user account over LDAP was not confirmed" in p
                       for p in paragraphs)
            assert any("using a Domain Administrator account over LDAP was not confirmed" in p
                       for p in paragraphs)
            assert "Manual verification and cleanup of `ADKIT-TEST$` are required." in paragraphs
    assert warnings == [expected]
