import io
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest
from rich.console import Console
from rich.table import Table

from ad_kit.commands.checks import policy
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.exceptions import CheckExecutionError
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
    assert "The machine account authenticated successfully over Server Message Block" in (
        finding.commentary
    )
    assert finding.evidence == [
        "On domain controller `dc`, `ms-DS-MachineAccountQuota` was configured as `10`.",
        "Authenticated user `user` successfully created machine account `ADKIT-TEST$`.",
        "The machine account `ADKIT-TEST$` authenticated successfully over SMB.",
        "The machine account was removed using the standard user account.",
    ]
    commentary = format_finding_sections(finding)["Commentary"]
    assert "The following excerpts show the LDAP query and machine-account creation results:" in (
        commentary
    )
    assert "Target DC: dc\nMethod: authenticated LDAP query\nms-DS-MachineAccountQuota: 10" in (
        commentary
    )
    assert "```\nLDAP result: success\n```" in commentary
    assert commentary.index("```") < commentary.index("1. On domain controller")
    assert "1. On domain controller `dc`, `ms-DS-MachineAccountQuota`" in commentary
    assert "4. The machine account was removed" in commentary
    assert "<ol>" in render_html([finding])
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
     "Creation of test machine account `ADKIT-TEST$` was not confirmed."),
    (True, False, "Domain Admin Required", "Machine Account Creation by Standard User",
     "Manual verification and cleanup of `ADKIT-TEST$` are required."),
    (True, True, "Standard User", "Machine Account Creation by Standard User",
     "The machine account was removed using the standard user account."),
    (True, True, "Domain Administrator", "Machine Account Creation by Standard User",
     "The machine account was removed using a Domain Administrator account."),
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
    assert expected in finding.evidence
    assert [excerpt.output for excerpt in finding.commentary_excerpts] == [
        "Target DC: dc\nMethod: authenticated LDAP query\nms-DS-MachineAccountQuota: 10"
    ]
    assert "machine-account creation results" not in finding.commentary_excerpts_introduction
    assert ("SMB authentication as `ADKIT-TEST$` was not confirmed." in finding.evidence) == created
    if not created:
        assert not any("Removal" in item or "authenticated" in item for item in finding.evidence)
        assert "machine authentication was not attempted" in finding.commentary
        assert "SMBConnection" not in finding.commentary
    else:
        assert "attempted but not confirmed" in finding.commentary
    if method == "Domain Administrator":
        assert "Removal using the standard user account was not confirmed." in finding.evidence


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
    assert any("Manual verification and cleanup" in item for item in findings[0].evidence)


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
    assert not any("manual verification and cleanup" in item for item in findings[0].evidence)
    assert "Creation of test machine account `ADKIT-TEST$` was not confirmed." in (
        findings[0].evidence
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
