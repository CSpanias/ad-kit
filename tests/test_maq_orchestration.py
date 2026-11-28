import io
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest
from rich.console import Console
from rich.table import Table

from ad_kit.commands.checks import policy
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.exceptions import CheckExecutionError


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
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(evidence=[]))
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
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(evidence=[]))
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
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(evidence=[]))
    monkeypatch.setattr(policy, "record_findings", lambda entries: findings.extend(entries))

    policy.run_maq_checks("standard-secret")

    assert results["machine_deleted"] is False
    assert results["cleanup_method"] == "Manual Intervention Required"
    assert warnings == [("machine account", "ADKIT-TEST$", "maq-create-machine")]
    assert len(findings) == 1
    assert any("manual remediation" in item for item in findings[0].evidence)


@pytest.mark.parametrize("retry", [True, False])
def test_maq_explains_cleanup_before_prompt_and_warns_only_at_end(monkeypatch, retry):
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
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(evidence=[]))
    policy.run_maq_checks("password")
    text = output.getvalue()
    prompt = text.index("Retry machine account cleanup")
    assert text.index("Machine Account Quota: 10") < prompt
    assert text.index("Created machine account ADKIT-TEST$") < prompt
    assert "standard user cleanup was not confirmed" in text[:prompt]
    if retry:
        assert "[y/N]: y\n\nDomain Administrator Username:" in text
        assert "Manual cleanup required." not in text
    else:
        assert text.rstrip().endswith("[!] Manual cleanup required.")


def test_maq_console_summarizes_container_evidence_without_false_cleanup(monkeypatch):
    output = io.StringIO()
    findings = []
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())

    def check(*_args):
        append_captured_evidence([
            CheckEvidence("maq", [], "Quota: 10", ""),
            CheckEvidence("maq-computer-containers", [], "Object: container\n" * 120, ""),
            CheckEvidence("maq-policy", [], "Target: dc\nResult: Unknown", ""),
            CheckEvidence("maq-create-machine", [], "LDAP result: insufficientAccessRights", ""),
        ])
        return {
            "machine_account_quota": "10", "machine_join_group": "Unknown",
            "machine_created": False, "machine_authenticated": False,
            "machine_deleted": False, "cleanup_method": "None", "machine_name": "ADKIT-TEST",
        }

    monkeypatch.setattr(policy, "maq_check", check)
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(evidence=[]))
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    policy.run_maq_checks("password")
    text = output.getvalue()
    assert "ms-DS-MachineAccountQuota: 10" in text
    assert "insufficientAccessRights" in text
    assert "maq-computer-containers.txt" not in text
    assert "Object: container" not in text
    assert "1. Checking MAQ" in text
    assert "2. Creating a machine account" in text
    assert text.count("1. Checking MAQ") == 1
    assert "Result: Unknown" in text
    assert len(text.splitlines()) < 30
    assert not any("manual remediation" in item for item in findings[0].evidence)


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
    monkeypatch.setattr(policy, "load_finding", lambda *_args: SimpleNamespace(evidence=[]))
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
