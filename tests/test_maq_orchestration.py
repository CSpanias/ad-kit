import io
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest
from rich.console import Console
from rich.table import Table

from ad_kit.commands.checks import policy
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.reporting import json as json_report
from ad_kit.reporting.html import render_html, screenshot_card_image_pages
from ad_kit.reporting.markdown import format_finding_sections


@pytest.mark.parametrize("cleanup_result", ["success", "success (0)"])
def test_maq_proof_marks_attribute_group_and_cleanup_result(monkeypatch, cleanup_result):
    findings = []
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "record_findings", findings.extend)

    def check(*_args):
        append_captured_evidence([
            CheckEvidence("maq", [], "Quota: 10", ""),
            CheckEvidence("maq-policy", [], "Result: Authenticated Users", ""),
            CheckEvidence("maq-create-machine", [], "LDAP result: success", ""),
            CheckEvidence("maq-auth-machine", [], "Result: authenticated", ""),
            CheckEvidence("maq-delete-machine", [], f"LDAP result: {cleanup_result}", ""),
        ])
        return {
            "machine_account_quota": "10", "machine_join_group": "Authenticated Users",
            "machine_name": "ADKIT-TEST", "machine_created": True,
            "machine_authenticated": True, "machine_deleted": True,
            "cleanup_method": "Standard User",
        }

    monkeypatch.setattr(policy, "maq_check", check)
    policy.run_maq_checks("password")
    finding, = findings
    assert finding.title == "Machine Account Creation by Standard User"
    assert not finding.evidence
    commentary = format_finding_sections(finding)["Commentary"]
    assert "Target DC: dc\nMethod: authenticated LDAP query\nms-DS-MachineAccountQuota: 10" in (
        commentary
    )
    assert "```text\nLDAP result: success\n```" in commentary
    assert commentary.index("First, the standard user") < commentary.index(
        "ms-DS-MachineAccountQuota: 10"
    ) < commentary.index("Then, the standard user") < commentary.index(
        "LDAP result: success"
    ) < commentary.index("Next, the machine account") < commentary.index(
        "Result: authenticated"
    ) < commentary.index("Finally, the machine account") < commentary.rindex(
        f"LDAP result: {cleanup_result}"
    )
    assert "authenticated successfully over Server Message Block" in commentary
    assert "1. On domain controller" not in commentary
    html = render_html([finding])
    assert '<pre class="commentary-excerpt"><code>LDAP result: success</code></pre>' in html
    for tool, path in (
        ("LDAPConnection", "impacket/ldap/ldap.py"),
        ("SMBConnection", "impacket/smbconnection.py"),
    ):
        url = f"https://github.com/fortra/impacket/blob/master/{path}"
        assert f"`{tool}` ([source]({url}))" in commentary
        assert (
            f'`{tool}` (<a href="{url}" target="_blank" '
            'rel="noopener noreferrer">source</a>)'
        ) in html
    assert "```text\nLDAP result: success\n```" in json_report.integration_finding(finding)[
        "description"
    ]
    assert not finding.screenshot_steps[0].wrap
    assert all(step.wrap for step in finding.screenshot_steps[1:])
    page, = screenshot_card_image_pages(finding)
    assert '<mark class="screenshot-proof">ms-DS-MachineAccountQuota: 10</mark>' in page
    assert '<mark class="screenshot-proof">Result: Authenticated Users</mark>' in page
    assert (
        f'LDAP result: <mark class="screenshot-proof">{cleanup_result}</mark>'
    ) in page.split("4. Removing the machine account as standard user")[1]
    assert finding.commentary_note.strip() == (
        "No delegation or privilege-escalation attack was attempted."
    )


@pytest.mark.parametrize(("created", "deleted", "method", "title", "expected"), [
    (False, False, "None", "Non-Zero Machine Account Quota",
     "creation of the test machine account `ADKIT-TEST$`"),
    (True, False, "Domain Admin Required", "Machine Account Creation by Standard User",
     "Manual verification and cleanup of `ADKIT-TEST$` are required."),
    (True, True, "Standard User", "Machine Account Creation by Standard User",
     "the machine account was removed using the standard user account"),
    (True, True, "Domain Administrator", "Machine Account Creation by Standard User",
     "the machine account was removed using a Domain Administrator account"),
])
def test_maq_reports_observed_outcomes(monkeypatch, created, deleted, method, title, expected):
    results = {
        "machine_account_quota": "10", "machine_join_group": "Unknown",
        "machine_created": created, "machine_authenticated": False,
        "machine_deleted": deleted, "cleanup_method": method, "machine_name": "ADKIT-TEST",
    }
    findings = []
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "maq_check", lambda *_args: results)
    monkeypatch.setattr(policy, "domain_admin_available", lambda: False)
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *_args: None)
    monkeypatch.setattr(policy, "record_findings", findings.extend)

    policy.run_maq_checks("password")

    finding, = findings
    assert finding.title == title
    commentary = format_finding_sections(finding)["Commentary"]
    assert expected in commentary
    assert finding.commentary_excerpts[0].output == (
        "Target DC: dc\nMethod: authenticated LDAP query\nms-DS-MachineAccountQuota: 10"
    )
    assert not finding.evidence
    if not created:
        assert "Removal" not in commentary
        assert "Machine authentication was not attempted" in commentary
        assert "SMBConnection" not in commentary
    else:
        assert "attempted but not confirmed" in commentary
    if method == "Domain Administrator":
        assert "using the standard user account over LDAP was not confirmed" in commentary


@pytest.mark.parametrize(("cleanup_response", "expected"), [
    ("LDAP result: insufficientAccessRights", "could not be achieved due to insufficient permissions"),
    ("Error: connection interrupted", "over LDAP was not confirmed"),
])
def test_maq_steps_show_failed_authentication_and_cleanup(monkeypatch, cleanup_response, expected):
    findings = []
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(policy, "domain_admin_available", lambda: True)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "admin-secret"))
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *_args: None)

    def check(*_args):
        append_captured_evidence([
            CheckEvidence("maq-create-machine", [], "LDAP result: success", ""),
            CheckEvidence("maq-auth-machine", [], "Error: authentication failed", ""),
            CheckEvidence("maq-delete-machine", [], cleanup_response, ""),
        ])
        return {
            "machine_account_quota": "10", "machine_join_group": "Unknown",
            "machine_name": "ADKIT-TEST", "machine_password": "machine-secret",
            "machine_created": True, "machine_authenticated": False, "machine_deleted": False,
            "cleanup_method": "Domain Admin Required",
        }

    def delete(*_args):
        append_captured_evidence([
            CheckEvidence("maq-delete-machine-da", [], "LDAP result: insufficientAccessRights", ""),
        ])
        return False

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy, "delete_machine_account", delete)
    policy.run_maq_checks("standard-secret")

    finding, = findings
    commentary = format_finding_sections(finding)["Commentary"]
    assert commentary.index("attempted but not confirmed") < commentary.index(
        "Error: authentication failed"
    ) < commentary.index(expected)
    assert commentary.index("using a Domain Administrator account over LDAP was not confirmed") < (
        commentary.index("Manual verification and cleanup of `ADKIT-TEST$`")
    )
    assert cleanup_response in commentary
    assert "LDAP result: insufficientAccessRights" in commentary
    assert ("could not be achieved due to insufficient permissions" in commentary) == (
        cleanup_response == "LDAP result: insufficientAccessRights"
    )
    assert "authenticated successfully" not in commentary
    assert all(secret not in commentary for secret in (
        "standard-secret", "machine-secret", "admin-secret",
    ))


@pytest.mark.parametrize(
    ("quota", "color_code"),
    [
        ("2", "31"),
        ("0", "32"),
    ],
)
def test_maq_quota_value_color(
    monkeypatch,
    quota,
    color_code,
):
    results = {
        "machine_account_quota": quota,
        "machine_join_group": "Authenticated Users",
        "machine_created": False,
        "machine_authenticated": False,
        "machine_deleted": False,
        "cleanup_method": "None",
        "machine_name": "ADKIT-TEST",
        "machine_password": "test-password",
    }
    printed = []

    @contextmanager
    def fake_progress(_message):
        yield

    def fake_print(*args, **kwargs):
        printed.append(args)

    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "192.0.2.1",
        "standard_user": "test-user",
    })
    monkeypatch.setattr(policy, "progress", fake_progress)
    monkeypatch.setattr(policy, "maq_check", lambda *_args: results)
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(
        commentary="", evidence=[], screenshot_steps=[],
    ))
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    monkeypatch.setattr(policy.console, "print", fake_print)

    policy.run_maq_checks("test-password")

    tables = [args[0] for args in printed if args and isinstance(args[0], Table)]
    rendered = Console(
        record=True,
        force_terminal=True,
        color_system="standard",
    )
    rendered.print(tables[0])

    assert f"\x1b[{color_code}m{quota}\x1b[0m" in rendered.export_text(styles=True)


def test_maq_admin_cleanup_uses_ldap(monkeypatch):
    results = {
        "machine_account_quota": "10",
        "machine_join_group": "Authenticated Users",
        "machine_created": True,
        "machine_authenticated": True,
        "machine_deleted": False,
        "cleanup_method": "Domain Admin Required",
        "machine_name": "ADKIT-TEST",
        "machine_password": "machine-secret",
    }
    commands = []
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "test-user",
    })
    monkeypatch.setattr(policy, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(policy, "maq_check", lambda *_args: results)
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "admin-secret"))
    monkeypatch.setattr(
        policy, "delete_machine_account",
        lambda *args: commands.append(args) or True,
    )
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(
        commentary="", evidence=[], screenshot_steps=[],
    ))
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)

    policy.run_maq_checks("standard-secret")

    assert commands == [(
        "maq-delete-machine-da", "192.0.2.1", "example.test",
        "admin", "admin-secret", "ADKIT-TEST",
    )]
    assert results["machine_deleted"] is True
    assert results["cleanup_method"] == "Domain Administrator"


def test_maq_admin_cleanup_can_be_declined(monkeypatch):
    results = {
        "machine_account_quota": "10",
        "machine_join_group": "Authenticated Users",
        "machine_created": True,
        "machine_authenticated": True,
        "machine_deleted": False,
        "cleanup_method": "Domain Admin Required",
        "machine_name": "ADKIT-TEST",
        "machine_password": "machine-secret",
    }
    warnings = []
    findings = []
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "standard_user": "test-user",
    })
    monkeypatch.setattr(policy, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(policy, "maq_check", lambda *_args: results)
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(
        policy, "authenticate_domain_admin",
        lambda: pytest.fail("Declined cleanup must not request credentials"),
    )
    monkeypatch.setattr(
        policy, "delete_machine_account",
        lambda *_args: pytest.fail("Declined cleanup must not run"),
    )
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *args: warnings.append(args))
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(
        commentary="", evidence=[], screenshot_steps=[],
    ))
    monkeypatch.setattr(policy, "record_findings", lambda entries: findings.extend(entries))

    policy.run_maq_checks("standard-secret")

    assert results["machine_deleted"] is False
    assert results["cleanup_method"] == "Manual Intervention Required"
    assert warnings == [("machine account", "ADKIT-TEST$", "maq-create-machine")]
    assert len(findings) == 1
    assert any(
        "Manual verification and cleanup" in item.introduction
        for item in findings[0].commentary_excerpts
    )


@pytest.mark.parametrize("retry", [True, False])
def test_maq_reports_failed_cleanup_before_prompt_and_warns_only_at_end(monkeypatch, retry):
    output = io.StringIO()
    console = Console(file=output, width=160)
    monkeypatch.setattr(policy, "console", console)
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    result = {
        "machine_account_quota": "10", "machine_join_group": "Authenticated Users",
        "machine_created": True, "machine_authenticated": True, "machine_deleted": False,
        "cleanup_method": "Domain Admin Required", "machine_name": "ADKIT-TEST",
        "machine_password": "machine-secret",
    }

    def check(*_args):
        return result

    def confirm(message, **_kwargs):
        console.print(f"{message} [y/N]: {'y' if retry else 'n'}", markup=False)
        return retry

    def authenticate():
        console.print("Domain Administrator Username:", markup=False)
        return "admin", "secret"

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy.typer, "confirm", confirm)
    monkeypatch.setattr(policy, "authenticate_domain_admin", authenticate)
    monkeypatch.setattr(policy, "delete_machine_account", lambda *_args: True)
    monkeypatch.setattr(
        policy, "warn_test_artifact_remaining",
        lambda *_args: console.print("[!] Manual cleanup required.", markup=False),
    )
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(
        commentary="", evidence=[], screenshot_steps=[],
    ))
    policy.run_maq_checks("password")
    text = output.getvalue()
    assert "Standard user cleanup failed.\nRetry machine account cleanup" in text
    assert "Machine Account Quota: 10" not in text
    assert "Created machine account ADKIT-TEST$" not in text
    if retry:
        assert "[y/N]: y\n\nDomain Administrator Username:" in text
        assert "Manual cleanup required." not in text
    else:
        assert text.rstrip().endswith("[!] Manual cleanup required.")


def test_maq_console_summarizes_container_evidence_without_false_cleanup(monkeypatch):
    output = io.StringIO()
    findings = []
    monkeypatch.setattr(
        policy, "console",
        Console(file=output, width=160, force_terminal=True, color_system="truecolor"),
    )
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())

    def check(*_args):
        append_captured_evidence([
            CheckEvidence("maq", [], "Quota: 10", ""),
            CheckEvidence("maq-computer-containers", [], "Object: container\n" * 120, ""),
            CheckEvidence(
                "maq-policy", [],
                "Target: dc\nMethod: authenticated SMB read of linked policy templates\n"
                "Result: Unknown", "",
            ),
            CheckEvidence("maq-create-machine", [],
                          "Target: dc\nMethod: authenticated NTLM/SASL LDAP add\n"
                          "Account: ADKIT-TEST$\nDistinguished name: CN=ADKIT-TEST\n"
                          "LDAP result: insufficientAccessRights", ""),
        ])
        return {
            "machine_account_quota": "10", "machine_join_group": "Unknown",
            "machine_created": False, "machine_authenticated": False,
            "machine_deleted": False, "cleanup_method": "None", "machine_name": "ADKIT-TEST",
        }

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(
        commentary="", evidence=[], screenshot_steps=[],
    ))
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    policy.run_maq_checks("password")
    text = output.getvalue()
    assert "ms-DS-MachineAccountQuota: 10" in text
    assert "insufficientAccessRights" in text
    assert text.count("Target DC: dc") == 1
    assert "Account: ADKIT-TEST$" in text
    assert "Distinguished name:" not in text
    assert "maq-computer-containers.txt" not in text
    assert "Object: container" not in text
    assert "1. Checking MAQ" in text
    assert "2. Creating a machine account" in text
    assert "\x1b[48;2;255;255;204m" not in text
    assert text.count("1. Checking MAQ") == 1
    assert (
        "ms-DS-MachineAccountQuota: 10\n"
        "Method: authenticated SMB read of linked policy templates"
    ) in text
    assert "Result: Unknown" in text
    assert len(text.splitlines()) < 30
    assert not any(
        "manual verification and cleanup" in item.introduction.casefold()
        for item in findings[0].commentary_excerpts
    )
    assert "creation of the test machine account `ADKIT-TEST$`" in (
        findings[0].commentary_excerpts[1].introduction
    )
    assert findings[0].evidence_in_commentary
    assert findings[0].commentary_note_after_evidence
    assert not findings[0].show_evidence_heading
    steps = findings[0].screenshot_steps
    assert [step.title for step in steps] == ["1. Checking MAQ", "2. Creating a machine account"]
    assert (
        "Target DC: dc\nMethod: authenticated LDAP query\nms-DS-MachineAccountQuota: 10"
    ) in steps[0].output
    assert all(step.table is None for step in steps)
    assert "Method: authenticated SMB read of linked policy templates" in steps[0].output
    assert "LDAP result: insufficientAccessRights" in steps[1].output
    assert "Object: container" not in "".join(step.output for step in steps)
    assert "LDAP result: insufficientAccessRights" in findings[0].commentary_excerpts[1].output
    assert "LDAP result: success" not in findings[0].commentary_excerpts[1].output


@pytest.mark.parametrize("retry", [True, False])
def test_maq_progress_pauses_for_prompt_and_only_shows_admin_when_attempted(monkeypatch, retry):
    events = []

    class Tracker:
        def __init__(self, *_args, **_kwargs):
            pass

        def add_task(self, description, total):
            assert total == 5
            return 0

        def update(self, _task, **kwargs):
            events.append(("update", kwargs.get("description"), kwargs["completed"]))

        def __enter__(self):
            events.append(("start",))
            return self

        def __exit__(self, *_args):
            events.append(("stop",))

    monkeypatch.setattr(policy, "Progress", Tracker)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })

    def check(_dc, _user, _password, on_step):
        for step in (1, 2, 3, 4):
            on_step(step)
        return {
            "machine_account_quota": "0", "machine_join_group": "Unknown",
            "machine_created": True, "machine_deleted": False,
            "cleanup_method": "Domain Admin Required", "machine_name": "ADKIT-TEST",
        }

    def confirm(*_args, **_kwargs):
        assert events[-1] == ("stop",)
        events.append(("prompt",))
        return retry

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy.typer, "confirm", confirm)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "secret"))
    monkeypatch.setattr(policy, "delete_machine_account", lambda *_args: True)
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *_args: None)
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    policy.run_maq_checks("password")
    descriptions = [event[1] for event in events if event[0] == "update" and event[1]]
    assert [description[:3] for description in descriptions] == (
        ["1/5", "2/5", "3/5", "4/5", "5/5"] if retry else ["1/5", "2/5", "3/5", "4/5"]
    )
    if retry:
        assert events.index(("prompt",)) < events.index(("start",), 1)


def test_maq_progress_renders_each_attempted_step(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(
        file=output, width=160, force_terminal=True, color_system=None
    ))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })

    def check(_dc, _user, _password, on_step):
        for step in (1, 2, 3, 4):
            on_step(step)
        return {
            "machine_account_quota": "0", "machine_join_group": "Unknown",
            "machine_created": True, "machine_deleted": False,
            "cleanup_method": "Domain Admin Required", "machine_name": "ADKIT-TEST",
        }

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "secret"))
    monkeypatch.setattr(policy, "delete_machine_account", lambda *_args: True)
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    policy.run_maq_checks("password")
    text = output.getvalue()
    assert all(f"{step}/5 " in text for step in range(1, 6))


def test_maq_warns_if_progress_fails_after_standard_cleanup(monkeypatch):
    warnings = []

    class Tracker:
        def __init__(self, *_args, **_kwargs):
            pass

        def add_task(self, *_args, **_kwargs):
            return 0

        def update(self, *_args, **_kwargs):
            raise OSError("console unavailable")

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr(policy, "Progress", Tracker)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "maq_check", lambda *_args: {
        "cleanup_method": "Domain Admin Required", "machine_name": "ADKIT-TEST",
    })
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *args: warnings.append(args))
    with pytest.raises(OSError, match="console unavailable"):
        policy.run_maq_checks("password")
    assert warnings == [("machine account", "ADKIT-TEST$", "maq-create-machine")]


@pytest.mark.parametrize("raises", [False, True])
def test_maq_failed_admin_cleanup_warns_after_evidence(monkeypatch, raises):
    output = io.StringIO()
    console = Console(file=output, width=160)
    incomplete = []
    monkeypatch.setattr(policy, "console", console)
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())

    def check(*_args):
        append_captured_evidence([CheckEvidence("maq", [], "Quota: 10", "")])
        return {
            "machine_account_quota": "10", "machine_join_group": "Unknown",
            "machine_created": True, "machine_authenticated": True,
            "machine_deleted": False, "cleanup_method": "Domain Admin Required",
            "machine_name": "ADKIT-TEST",
        }

    def cleanup(*_args):
        append_captured_evidence([
            CheckEvidence("maq-delete-machine-da", [], "Error: cleanup failed", "")
        ])
        if raises:
            raise CheckExecutionError("maq-delete-machine-da", [], stderr="cleanup failed")
        return False

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "secret"))
    monkeypatch.setattr(policy, "delete_machine_account", cleanup)
    monkeypatch.setattr(
        policy, "record_incomplete", lambda *args, **kwargs: incomplete.append(args)
    )
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(
        commentary="", evidence=[], screenshot_steps=[],
    ))
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    monkeypatch.setattr(
        policy, "warn_test_artifact_remaining",
        lambda *_args: console.print("[!] Manual cleanup required.", markup=False),
    )
    policy.run_maq_checks("password")
    text = output.getvalue()
    assert "5. Removing the machine account as Domain Administrator" in text
    assert "Error: cleanup failed" in text
    assert text.rstrip().endswith("[!] Manual cleanup required.")
    assert bool(incomplete) is raises


def test_maq_interrupted_cleanup_prompt_warns(monkeypatch):
    warnings = []
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "maq_check", lambda *_args: {
        "machine_account_quota": "10", "machine_join_group": "Unknown",
        "machine_created": True, "machine_deleted": False,
        "cleanup_method": "Domain Admin Required", "machine_name": "ADKIT-TEST",
    })

    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(policy.typer, "confirm", interrupt)
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *args: warnings.append(args))
    with pytest.raises(KeyboardInterrupt):
        policy.run_maq_checks("password")
    assert warnings == [("machine account", "ADKIT-TEST$", "maq-create-machine")]
