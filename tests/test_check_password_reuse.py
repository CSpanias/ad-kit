import io
import types
from contextlib import nullcontext

import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from ad_kit.commands import check
from ad_kit.commands.checks import credentials
from ad_kit.core.exceptions import CheckExecutionError

_real_batch = check._credential_batch


@pytest.fixture(autouse=True)
def isolate_reports(monkeypatch, tmp_path):
    monkeypatch.setattr(check, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(credentials, "save_session", lambda _session: None)
    monkeypatch.setattr(check, "_credential_batch", lambda _modules: nullcontext())
    monkeypatch.setattr(check, "run_autologon_checks", lambda *_args, **_kwargs: None)


def test_domain_admin_username_is_saved_and_reused_without_saving_password(monkeypatch, tmp_path):
    from ad_kit.core import util

    output = io.StringIO()
    monkeypatch.setattr(credentials, "console", Console(file=output))
    session_file = tmp_path / "session.json"
    monkeypatch.setattr(util, "get_session_file", lambda: session_file)
    util.save_session({"dc_ip": "dc", "standard_user": "user"})
    monkeypatch.setattr(credentials, "save_session", util.save_session)
    monkeypatch.setattr(credentials, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(credentials, "validate_credentials", lambda *_args: "valid")
    prompts = []
    values = iter(["admin", "secret", "another-secret"])
    monkeypatch.setattr(
        credentials.typer, "prompt", lambda label, **_kwargs: prompts.append(label) or next(values)
    )
    assert credentials.authenticate_domain_admin() == ("admin", "secret")
    output.seek(0)
    output.truncate()
    assert credentials.authenticate_domain_admin() == ("admin", "another-secret")
    assert prompts == [
        "Domain Administrator Username", "Domain Administrator Password",
        "Domain Administrator Password",
    ]
    assert util.load_session()["domain_admin"] == "admin"
    assert "secret" not in session_file.read_text()
    assert "Domain Administrator Username" not in output.getvalue()


def test_domain_admin_retry_can_change_saved_username(monkeypatch):
    session = {"dc_ip": "dc", "domain_admin": "old"}
    saved = []
    monkeypatch.setattr(credentials, "require_session", lambda: session.copy())
    monkeypatch.setattr(credentials, "save_session", lambda value: saved.append(value.copy()))
    monkeypatch.setattr(credentials, "progress", lambda *_args: nullcontext())
    states = iter(["invalid", "valid"])
    monkeypatch.setattr(credentials, "validate_credentials", lambda *_args: next(states))
    responses = iter(["bad-password", "new", "good-password"])
    monkeypatch.setattr(credentials.typer, "prompt", lambda *_args, **_kw: next(responses))
    monkeypatch.setattr(credentials.typer, "confirm", lambda *_args, **_kw: True)
    assert credentials.authenticate_domain_admin() == ("new", "good-password")
    assert saved == [{"dc_ip": "dc", "domain_admin": "new"}]


@pytest.mark.parametrize("admin", [False, True])
def test_authentication_success_is_followed_by_blank_line(monkeypatch, admin):
    output = io.StringIO()
    prompts = []
    console = Console(file=output)
    monkeypatch.setattr(credentials, "console", console)
    monkeypatch.setattr(credentials, "print_success", lambda message: console.print(message))
    monkeypatch.setattr(credentials, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(credentials, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(credentials, "validate_credentials", lambda *_args: "valid")
    monkeypatch.setattr(
        credentials.typer, "prompt", lambda label, **_kwargs: prompts.append(label) or "test"
    )

    if admin:
        credentials.authenticate_domain_admin()
    else:
        credentials.authenticate_standard_user()
        assert prompts == ["Enter the Standard User password"]
    assert output.getvalue().endswith("Authentication succeeded.\n\n")


@pytest.mark.parametrize("admin", [False, True])
def test_credential_prompts_and_retry_are_separated(monkeypatch, admin):
    output = io.StringIO()
    console = Console(file=output)
    monkeypatch.setattr(credentials, "console", console)
    monkeypatch.setattr(credentials, "print_error", lambda message: console.print(message))
    monkeypatch.setattr(credentials, "print_success", lambda message: console.print(message))
    monkeypatch.setattr(credentials, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(credentials, "progress", lambda *_args: nullcontext())
    statuses = iter(["invalid", "valid"])
    monkeypatch.setattr(credentials, "validate_credentials", lambda *_args: next(statuses))
    monkeypatch.setattr(
        credentials.typer, "prompt",
        lambda label, **_kwargs: console.print(f"{label}: (input)") or "test",
    )
    monkeypatch.setattr(
        credentials.typer, "confirm",
        lambda label, **_kwargs: console.print(f"{label} yes") or True,
    )
    if admin:
        credentials.authenticate_domain_admin()
        assert (
            "Domain Administrator Username: (input)\n"
            "Domain Administrator Password:"
        ) in output.getvalue()
        first_prompt = "Domain Administrator Username:"
    else:
        credentials.authenticate_standard_user()
        first_prompt = "Enter the Standard User password:"
    assert f"Invalid credentials.\n\nTry again? yes\n\n{first_prompt}" in output.getvalue()


def test_check_all_reuses_smb_password_for_asreproast(monkeypatch):
    asreproast_passwords = []

    monkeypatch.setattr(check, "run_ldap_checks", lambda: None)
    monkeypatch.setattr(
        check,
        "run_smb_checks",
        lambda std_pass=None: "smb-password",
    )

    def fake_asreproast(std_pass=None):
        asreproast_passwords.append(std_pass)
        return std_pass

    monkeypatch.setattr(check, "run_asreproast_checks", fake_asreproast)

    authenticated_checks = (
        "run_local_admin_checks",
        "run_password_policy_checks",
        "run_password_not_required_checks",
        "run_maq_checks",
        "run_dns_checks",
        "run_pre2k_checks",
        "run_nopac_checks",
        "run_scriptpath_checks",
        "run_privileged_group_checks",
        "run_delegation_checks",
        "run_kerberoast_checks",
        "run_adcs_checks",
        "run_ldap_info_checks",
        "run_tombstone_checks",
        "run_coercion_checks",
    )
    for name in authenticated_checks:
        monkeypatch.setattr(check, name, lambda *_args: None)

    check.run_checks()

    assert asreproast_passwords == ["smb-password"]


def test_selected_smb_and_asreproast_reuse_password(monkeypatch):
    asreproast_passwords = []

    monkeypatch.setattr(
        check,
        "run_smb_checks",
        lambda std_pass=None: "smb-password",
    )

    def fake_asreproast(std_pass=None):
        asreproast_passwords.append(std_pass)
        return std_pass

    monkeypatch.setattr(check, "run_asreproast_checks", fake_asreproast)

    check.run_selected_checks(["smb", "asreproast"])

    assert asreproast_passwords == ["smb-password"]


def test_check_all_does_not_add_extra_blank_line_prints(monkeypatch):
    printed = []

    monkeypatch.setattr(
        check.console,
        "print",
        lambda *args, **kwargs: printed.append(args),
    )
    monkeypatch.setattr(check, "run_ldap_checks", lambda: None)
    monkeypatch.setattr(
        check,
        "run_smb_checks",
        lambda std_pass=None: "smb-password",
    )
    monkeypatch.setattr(
        check,
        "run_asreproast_checks",
        lambda std_pass=None: std_pass,
    )

    authenticated_checks = (
        "run_local_admin_checks",
        "run_password_policy_checks",
        "run_password_not_required_checks",
        "run_maq_checks",
        "run_dns_checks",
        "run_pre2k_checks",
        "run_nopac_checks",
        "run_scriptpath_checks",
        "run_privileged_group_checks",
        "run_delegation_checks",
        "run_kerberoast_checks",
        "run_adcs_checks",
        "run_ldap_info_checks",
        "run_tombstone_checks",
        "run_coercion_checks",
    )
    for name in authenticated_checks:
        monkeypatch.setattr(check, name, lambda *_args: None)

    check.run_checks()

    assert printed == []


def test_selected_checks_does_not_add_extra_blank_line_prints(monkeypatch):
    printed = []

    monkeypatch.setattr(
        check.console,
        "print",
        lambda *args, **kwargs: printed.append(args),
    )
    monkeypatch.setattr(check, "run_ldap_checks", lambda: None)
    monkeypatch.setattr(
        check,
        "run_smb_checks",
        lambda std_pass=None: None,
    )

    check.run_selected_checks(["ldap", "smb"])

    assert printed == []


def test_check_all_exclusions_preserve_order_and_authentication(monkeypatch):
    calls = []
    exclude = set(check.AVAILABLE_CHECKS) - {"ldap", "asreproast", "maq", "dns"}
    exclude.add("dns")

    monkeypatch.setattr(check, "run_ldap_checks", lambda: calls.append(("ldap", None)))
    monkeypatch.setattr(
        check, "run_asreproast_checks",
        lambda password: calls.append(("asreproast", password)),
    )
    monkeypatch.setattr(check, "run_maq_checks", lambda password: calls.append(("maq", password)))
    monkeypatch.setattr(
        check, "run_dns_checks", lambda _password: pytest.fail("excluded DNS check ran")
    )
    monkeypatch.setattr(
        check, "authenticate_standard_user",
        lambda **_kwargs: calls.append(("auth", None)) or "secret"
    )
    monkeypatch.setattr(check.results, "write_reports", lambda *_args, **_kwargs: None)

    check.run_checks(exclude=exclude)
    assert calls == [
        ("ldap", None), ("asreproast", None), ("auth", None), ("maq", "secret"),
    ]


def test_check_all_with_only_unauthenticated_check_skips_password_prompt(monkeypatch):
    calls = []
    monkeypatch.setattr(check, "run_ldap_checks", lambda: calls.append("ldap"))
    monkeypatch.setattr(
        check, "authenticate_standard_user", lambda: pytest.fail("unexpected password prompt")
    )
    monkeypatch.setattr(check.results, "write_reports", lambda *_args, **_kwargs: None)
    check.run_checks(exclude=set(check.AVAILABLE_CHECKS) - {"ldap"})
    assert calls == ["ldap"]


def test_credentials_are_collected_once_and_never_prompted_again(monkeypatch):
    prompts = []
    monkeypatch.setattr(check, "_credential_batch", _real_batch)
    monkeypatch.setattr(check.typer, "confirm", lambda label, **_kw: prompts.append(label) or True)
    monkeypatch.setattr(check, "authenticate_standard_user", lambda **_kw: "std")
    monkeypatch.setattr(check, "authenticate_domain_admin", lambda: ("admin", "da"))
    with check._credential_batch(["ldap", "dns", "tombstone"]):
        assert credentials.authenticate_standard_user() == "std"
        assert credentials.authenticate_domain_admin() == ("admin", "da")
        assert credentials.domain_admin_available() is True
    assert "Standard User" in prompts[0] and "Domain Administrator" in prompts[1]
    assert credentials.domain_admin_available() is None


def test_declined_credentials_skip_dependent_checks_without_prompting(monkeypatch):
    monkeypatch.setattr(check, "_credential_batch", _real_batch)
    monkeypatch.setattr(check.typer, "confirm", lambda *_a, **_kw: False)
    with check._credential_batch(["dns"]):
        assert credentials.domain_admin_available() is False
        with pytest.raises(CheckExecutionError):
            credentials.authenticate_standard_user()


def test_declined_domain_admin_prompt_is_separated_from_check_output(monkeypatch):
    monkeypatch.setattr(check, "_credential_batch", _real_batch)
    monkeypatch.setattr(check, "ui", Console(force_terminal=False, width=200))
    app = typer.Typer()

    @app.command()
    def run():
        with check._credential_batch(["dns"]):
            check.ui.print("! ldap  coverage gap")

    result = CliRunner().invoke(app, input="n\nn\n")

    assert result.exit_code == 0
    assert "[Y/n]: n\n\n! ldap  coverage gap" in result.output


def test_check_summary_marks_findings(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output, force_terminal=False))
    check.results.reset()
    check._run_step(
        "raised",
        lambda: check.results._findings.append(types.SimpleNamespace(id="X-001")),
        None,
    )
    check._run_step("clean", lambda: None, None)
    text = output.getvalue()
    assert "● raised" in text and "1 finding" in text and "X-001" in text
    assert "✔ clean" in text


def test_check_summary_preserves_observations_and_findings_with_coverage_gaps(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output, force_terminal=False, width=200))
    check.results.reset()

    def partial():
        check.results.record_observation("machine account quota: 0")
        check.results._findings.append(types.SimpleNamespace(id="X-001"))
        check.results.record_incomplete("MAQ linked policy", "dc", "access denied", notify=False)

    try:
        check._run_step("maq", partial, None)
        check._run_step("clean", lambda: None, None)
        text = output.getvalue()
        assert "machine account quota: 0; 1 finding (X-001); 1 coverage gap:" in text
        assert "MAQ linked policy - dc: access denied" in text
        assert "✔ clean" in text
        assert text.count("machine account quota") == 1
    finally:
        check.results.reset()


def test_check_summary_summarizes_multiple_gaps_instead_of_showing_only_the_last(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output, force_terminal=False, width=200))
    check.results.reset()

    def partial():
        check.results.record_incomplete("SMB", "host-a", "no route", notify=False)
        check.results.record_incomplete("SMB", "host-b", "no route", notify=False)

    try:
        check._run_step("smb", partial, None)
        assert "2 coverage gaps (SMB); see HTML report" in output.getvalue()
        assert "host-b" not in output.getvalue()
    finally:
        check.results.reset()


def test_check_failure_after_finding_keeps_finding_visible(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output, force_terminal=False, width=200))
    check.results.reset()

    def partial():
        check.results._findings.append(types.SimpleNamespace(id="X-001"))
        raise RuntimeError("later probe failed")

    try:
        check._run_step("smb", partial, None)
        assert "1 finding (X-001)" in output.getvalue()
        assert "1 coverage gap: smb: later probe failed" in output.getvalue()
        assert check.results.has_failed_checks()
    finally:
        check.results.reset()


def test_check_progress_renders_completion_before_reports(monkeypatch):
    output = io.StringIO()
    tracker = check.Progress(
        check.MofNCompleteColumn(),
        check.TaskProgressColumn(),
        console=Console(file=output, force_terminal=True, color_system=None),
        auto_refresh=False,
        transient=True,
    )
    with tracker:
        task = tracker.add_task("Running coercion", total=18, completed=17)
        monkeypatch.setattr(check, "_tracker", tracker)
        monkeypatch.setattr(check, "_task", task)
        output.seek(0)
        output.truncate()

        check._advance()

        assert "18/18" in output.getvalue()
        assert "100%" in output.getvalue()
