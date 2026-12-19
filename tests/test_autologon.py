import io
import json
import sys
from contextlib import redirect_stdout
from types import SimpleNamespace

import pytest
from impacket.dcerpc.v5.rpcrt import DCERPCException
from rich.console import Console
from rich.text import Text

from ad_kit.checks import autologon
from ad_kit.commands import check
from ad_kit.commands.checks import credentials, hosts
from ad_kit.reporting import results


@pytest.fixture(autouse=True)
def isolate_results():
    results.reset()
    credentials.end_batch()
    yield
    results.reset()
    credentials.end_batch()


@pytest.mark.parametrize(
    ("outcomes", "expected_calls", "expected_role"),
    [
        ([True], ["Standard User/SMB"], "Standard User"),
        ([False], ["Standard User/SMB"], "Standard User"),
        ([None, True], ["Standard User/SMB", "Standard User/WinRM"], "Standard User"),
        (
            [None, None, True],
            ["Standard User/SMB", "Standard User/WinRM", "Domain Administrator/SMB"],
            "Domain Administrator",
        ),
        (
            [None, None, None, True],
            [
                "Standard User/SMB", "Standard User/WinRM",
                "Domain Administrator/SMB", "Domain Administrator/WinRM",
            ],
            "Domain Administrator",
        ),
        (
            [None, None, None, None],
            [
                "Standard User/SMB", "Standard User/WinRM",
                "Domain Administrator/SMB", "Domain Administrator/WinRM",
            ],
            None,
        ),
    ],
)
def test_fallback_stops_at_first_completed_query(
    monkeypatch, outcomes, expected_calls, expected_role,
):
    responses = iter(outcomes)
    calls = []
    diagnostics = []

    def probe(method):
        def run(host, address, domain, username, password, role, *_args):
            calls.append(f"{role}/{method}")
            present = next(responses)
            return (
                autologon.AutoLogonResult(present, False, role, method)
                if present is not None else None
            )
        return run

    monkeypatch.setattr(autologon, "_smb", probe("SMB"))
    monkeypatch.setattr(autologon, "_winrm", probe("WinRM"))
    result = autologon.autologon_check(
        "host", "192.0.2.1", "example.test",
        ("user", "secret"), ("admin", "admin-secret"), lambda _: False, diagnostics.append,
    )
    assert calls == expected_calls
    assert (result.role if result else None) == expected_role
    assert results.incomplete_count() == 0
    if result is None:
        assert "not assessed" in diagnostics[-1]


@pytest.fixture
def service(monkeypatch):
    events = []
    state = {"state": autologon.scmr.SERVICE_STOPPED, "start": autologon.scmr.SERVICE_DISABLED}
    rpc = SimpleNamespace(disconnect=lambda: events.append("disconnect"))
    monkeypatch.setattr(autologon, "_rpc", lambda *_args: rpc)
    monkeypatch.setattr(
        autologon.scmr, "hROpenSCManagerW", lambda *_args, **_kwargs: {"lpScHandle": "manager"}
    )
    monkeypatch.setattr(
        autologon.scmr, "hROpenServiceW",
        lambda *_args, **_kwargs: {"lpServiceHandle": "service"},
    )
    monkeypatch.setattr(
        autologon.scmr, "hRQueryServiceStatus",
        lambda *_args: {"lpServiceStatus": {"dwCurrentState": state["state"]}},
    )
    monkeypatch.setattr(
        autologon.scmr, "hRQueryServiceConfigW",
        lambda *_args: {"lpServiceConfig": {"dwStartType": state["start"]}},
    )
    monkeypatch.setattr(
        autologon.scmr, "hRCloseServiceHandle",
        lambda *_args: events.append("close"),
    )

    def configure(*_args, dwStartType):
        events.append(("configure", dwStartType))
        state["start"] = dwStartType

    def start(*_args):
        events.append("start")
        state["state"] = autologon.scmr.SERVICE_RUNNING

    def stop(*_args):
        events.append("stop")
        state["state"] = autologon.scmr.SERVICE_STOPPED

    monkeypatch.setattr(autologon.scmr, "hRChangeServiceConfigW", configure)
    monkeypatch.setattr(autologon.scmr, "hRStartServiceW", start)
    monkeypatch.setattr(autologon.scmr, "hRControlService", stop)
    monkeypatch.setattr(
        autologon, "_registry_read",
        lambda _connection, role, _notify:
        autologon.AutoLogonResult(True, False, role, "SMB/RRP"),
    )
    return state, events


@pytest.mark.parametrize("role", ["Standard User", "Domain Administrator"])
@pytest.mark.parametrize("approved", [False, True])
def test_service_changes_need_account_specific_approval_and_restore(
    service, role, approved,
):
    state, events = service
    prompts = []
    confirmed_actions = []
    result = autologon._service_retry(
        object(), "host", role, True,
        lambda message: prompts.append(message) or approved,
        lambda _message: None,
        lambda account, action: confirmed_actions.append((account, action)),
    )
    assert len(prompts) == 1
    assert role in prompts[0]
    assert state == {
        "state": autologon.scmr.SERVICE_STOPPED,
        "start": autologon.scmr.SERVICE_DISABLED,
    }
    assert (result is not None) == approved
    if approved:
        assert confirmed_actions == [(role, "Enabled"), (role, "Started")]
        assert events.index("start") < events.index("stop")
        assert ("configure", autologon.scmr.SERVICE_DEMAND_START) in events
        assert ("configure", autologon.scmr.SERVICE_DISABLED) in events
    else:
        assert events == []
        assert confirmed_actions == []


@pytest.mark.parametrize("running", [False, True])
def test_available_service_inspection_does_not_modify_without_approval(service, running):
    state, events = service
    if running:
        state["state"] = autologon.scmr.SERVICE_RUNNING
    prompts = []
    autologon._service_retry(
        object(), "host", "Standard User", False,
        lambda message: prompts.append(message) or False, lambda _: None,
    )
    assert len(prompts) == (0 if running else 1)
    assert not any(event in events for event in ("start", "stop"))


def test_failed_read_still_restores_service(monkeypatch, service):
    state, events = service

    def failed_read(*_args):
        raise DCERPCException(error_code=5)

    monkeypatch.setattr(autologon, "_registry_read", failed_read)
    diagnostics = []
    assert autologon._service_retry(
        object(), "host", "Standard User", True, lambda _: True, diagnostics.append,
    ) is None
    assert state["state"] == autologon.scmr.SERVICE_STOPPED
    assert state["start"] == autologon.scmr.SERVICE_DISABLED
    assert "stop" in events
    assert any("attempt failed" in message for message in diagnostics)


def test_cleanup_failure_is_explicit_and_does_not_discard_finding(monkeypatch, service):
    state, events = service

    def failed_stop(*_args):
        raise DCERPCException(error_code=5)

    monkeypatch.setattr(autologon.scmr, "hRControlService", failed_stop)
    diagnostics = []
    result = autologon._service_retry(
        object(), "host", "Domain Administrator", True, lambda _: True, diagnostics.append,
    )
    assert result.password_present
    assert any("CLEANUP FAILED" in message for message in diagnostics)
    assert state["start"] == autologon.scmr.SERVICE_DISABLED
    assert ("configure", autologon.scmr.SERVICE_DISABLED) in events


def test_service_query_denial_prompts_but_never_changes_unknown_state(monkeypatch, service):
    _state, events = service

    def denied(*_args, **_kwargs):
        raise DCERPCException(error_code=5)

    monkeypatch.setattr(autologon.scmr, "hROpenServiceW", denied)
    prompts, diagnostics = [], []
    assert autologon._service_retry(
        object(), "host", "Standard User", True,
        lambda message: prompts.append(message) or True, diagnostics.append,
    ) is None
    assert len(prompts) == 1
    assert "no service changes made" in diagnostics[0]
    assert "start" not in events


@pytest.mark.parametrize("present", [False, True])
@pytest.mark.parametrize("close_failure", [False, True])
def test_smb_registry_query_never_exports_password(monkeypatch, present, close_failure):
    rpc = SimpleNamespace(disconnect=lambda: None)
    monkeypatch.setattr(autologon, "_rpc", lambda *_args: rpc)
    monkeypatch.setattr(autologon.rrp, "hOpenLocalMachine", lambda *_args: {"phKey": "root"})
    monkeypatch.setattr(
        autologon.rrp, "hBaseRegOpenKey",
        lambda *_args, **_kwargs: {"phkResult": "key"},
    )
    def close(*_args):
        if close_failure:
            raise DCERPCException(error_code=5)

    monkeypatch.setattr(autologon.rrp, "hBaseRegCloseKey", close)
    queried = []

    def query(_rpc, _key, name):
        queried.append(name)
        if name == "DefaultPassword":
            if not present:
                raise DCERPCException(error_code=autologon.system_errors.ERROR_FILE_NOT_FOUND)
            return autologon.rrp.REG_SZ, "Recovered-Secret!\x00"
        return autologon.rrp.REG_SZ, "0\x00"

    monkeypatch.setattr(autologon.rrp, "hBaseRegQueryValue", query)
    diagnostics = []
    result = autologon._registry_read(object(), "Standard User", diagnostics.append)
    assert result.password_present == present
    assert result.enabled is False
    assert "Recovered-Secret!" not in repr(result)
    assert result.password_preview == ("Recov[REDACTED]" if present else "")
    assert queried == ["DefaultPassword", "AutoAdminLogon"]
    if close_failure:
        assert len(diagnostics) == 2
        assert "access denied" in diagnostics[0]


@pytest.fixture
def winrm(monkeypatch):
    clients = []
    payload = {"password_present": True, "enabled": False, "password": "Recovered"}

    class Client:
        def __init__(self, address, **kwargs):
            clients.append(kwargs)
            self.wsman = SimpleNamespace(close=lambda: None)

    class PowerShell:
        state = autologon.PSInvocationState.COMPLETED
        had_errors = False

        def __init__(self, _pool):
            self.output = [json.dumps(payload)]

        def add_script(self, script):
            pass

        def add_cmdlet(self, _name):
            return self

        def add_parameter(self, _name):
            return self

        def begin_invoke(self):
            pass

    class Pool:
        def __init__(self, _wsman):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr(autologon, "Client", Client)
    monkeypatch.setattr(autologon, "PowerShell", PowerShell)
    monkeypatch.setattr(autologon, "RunspacePool", Pool)
    return clients, payload, PowerShell


def test_winrm_returns_only_validated_metadata(winrm):
    clients, _payload, _powershell = winrm
    result = autologon._winrm(
        "host", "192.0.2.1", "example.test", "user", "secret", "Standard User",
        lambda message: pytest.fail(message),
    )
    assert result == autologon.AutoLogonResult(
        True, False, "Standard User", "WinRM HTTPS/5986", "Rec[REDACTED]", "Recovered"
    )
    assert clients[0]["encryption"] == "always"
    assert clients[0]["cert_validation"] is True
    assert clients[0]["connection_timeout"] == 10
    assert clients[0]["read_timeout"] == 15


def test_invalid_winrm_response_does_not_leak_password(winrm):
    clients, payload, _powershell = winrm
    payload["unexpected_password"] = "Recovered-Secret!"
    diagnostics = []
    assert autologon._winrm(
        "host", "192.0.2.1", "example.test", "user", "secret", "Standard User",
        diagnostics.append,
    ) is None
    assert [client["port"] for client in clients] == [5986, 5985]
    assert "Recovered-Secret!" not in repr(diagnostics)


@pytest.mark.parametrize(
    ("https_fails", "expected_method"),
    [(False, "WinRM HTTPS/5986"), (True, "WinRM HTTP/5985")],
)
def test_winrm_transport_is_explicit_in_console_report_and_evidence(
    monkeypatch, tmp_path, winrm, https_fails, expected_method,
):
    from ad_kit.reporting import json as json_report

    original_client = autologon.Client

    def connect(address, **kwargs):
        if https_fails and kwargs["ssl"]:
            raise TimeoutError("HTTPS connection timed out")
        return original_client(address, **kwargs)

    monkeypatch.setattr(autologon, "Client", connect)
    monkeypatch.setattr(autologon, "_smb", lambda *_args: None)
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("login-secret", None)
    output = io.StringIO()
    hosts.run_autologon_checks("login-secret", output=Console(file=output))
    text = output.getvalue()
    assert f"registry query completed via {expected_method}." in text
    assert ("WinRM HTTPS/5986 failed (TimeoutError)." in text) == https_fails
    assert "WinRM HTTP/5985 failed" not in text
    assert expected_method in json_report.get_findings()[0]["description"]
    assert f"Method: {expected_method}" in (tmp_path / "autologon-192.0.2.1.txt").read_text()


def test_winrm_polling_has_deadline(monkeypatch, winrm):
    _clients, _payload, powershell = winrm
    powershell.state = autologon.PSInvocationState.RUNNING
    stopped = []
    monkeypatch.setattr(powershell, "stop", lambda _: stopped.append(True), raising=False)
    times = iter([0, 31, 40, 71])
    monkeypatch.setattr(autologon.time, "monotonic", lambda: next(times))
    diagnostics = []
    assert autologon._winrm(
        "host", "192.0.2.1", "example.test", "user", "secret", "Standard User",
        diagnostics.append,
    ) is None
    assert stopped == [True, True]
    assert all("TimeoutError" in message for message in diagnostics)


@pytest.mark.parametrize("role", ["Standard User", "Domain Administrator", None])
def test_runner_reports_only_detections_and_never_a_gap(monkeypatch, tmp_path, role):
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    (tmp_path / "dc-hostnames.txt").write_text("dc.example.test\n", encoding="utf-8")
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("std-secret", ("admin", "da-secret"))
    observed = []

    def assess(
        host, address, domain, standard_user, domain_admin, confirm, notify, service_control,
        stage=None, evidence=None,
    ):
        observed.append((standard_user, domain_admin))
        assert "std-secret" in standard_user
        assert "da-secret" in domain_admin
        assert confirm("Try service changes?") is True
        return autologon.AutoLogonResult(True, False, role, "WinRM") if role else None

    monkeypatch.setattr(hosts, "autologon_check", assess)
    monkeypatch.setattr(hosts.typer, "confirm", lambda _message, default, **_kwargs: default)
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output))
    check._run_step("autologon", lambda: hosts.run_autologon_checks("std-secret"), None)
    assert len(observed) == 1  # Known DC hostname and address are deduplicated.
    assert results.incomplete_count() == 0
    assert results.finding_count() == (0 if role is None else 1)
    assert "clean" not in output.getvalue()
    if role:
        from ad_kit.reporting import json as json_report

        expected = "AUTOLOGON-001" if role == "Standard User" else "AUTOLOGON-002"
        assert results.finding_ids_since(0) == [expected]
        assert "dc.example.test" in json_report.get_findings()[0]["description"]
        evidence = (tmp_path / "autologon-dc.example.test.txt").read_text()
        assert "std-secret" not in evidence
        assert "da-secret" not in evidence
        assert "present and nonempty" in evidence
        assert "AutoLogon enabled: No" in evidence
    else:
        assert "not assessed" in (tmp_path / "autologon-dc.example.test.txt").read_text()


def test_da_only_selected_check_does_not_require_standard_user(monkeypatch, tmp_path):
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    credentials.start_batch(None, ("admin", "secret"))
    supplied = []
    monkeypatch.setattr(
        hosts, "autologon_check",
        lambda host, address, domain, standard, admin, *_args:
        supplied.append((standard, admin)),
    )
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    check.AVAILABLE_CHECKS["autologon"].runner(None)
    assert supplied == [(None, ("admin", "secret"))]
    assert results.incomplete_count() == 0


def test_service_prompt_visible_inside_progress(monkeypatch, tmp_path):
    import typer
    from typer.testing import CliRunner

    app = typer.Typer()
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    approvals = []

    def assess(
        host, address, domain, standard, admin, confirm, notify, service_control,
        stage=None, evidence=None,
    ):
        approvals.append(confirm("Try enabling RemoteRegistry as Standard User?"))
        approvals.append(confirm("Try enabling RemoteRegistry as Domain Administrator?"))

    monkeypatch.setattr(hosts, "autologon_check", assess)

    @app.command()
    def run():
        credentials.start_batch("secret", ("admin", "admin-secret"))
        with check._tracking(1):
            check._run_step("autologon", lambda: check._run_autologon("secret"), None)

    response = CliRunner().invoke(app, [], input="n\ny\n")
    assert response.exit_code == 0, response.output
    assert "Try enabling RemoteRegistry as Standard User?" in response.output
    assert "Try enabling RemoteRegistry as Domain Administrator?" in response.output
    assert approvals == [False, True]


@pytest.mark.parametrize("answer", ["n", "y", "no", "yes", "", "invalid\ny"])
@pytest.mark.parametrize("role", ["Standard User", "Domain Administrator"])
def test_service_prompt_visible_before_terminal_reads_input(monkeypatch, tmp_path, answer, role):
    from rich.file_proxy import FileProxy

    output = io.StringIO()
    console = Console(file=output, force_terminal=True, width=240)
    ui = Console(file=output, force_terminal=True, width=240)
    seen = []
    approvals = []

    def read_input(_prompt):
        assert not isinstance(sys.stdout, FileProxy)
        assert not check._tracker.live.is_started
        seen.append(output.getvalue())
        return input(_prompt)

    monkeypatch.setattr(sys, "stdin", io.StringIO(answer + "\n"))
    monkeypatch.setitem(hosts.typer.confirm.__globals__, "visible_prompt_func", read_input)
    monkeypatch.setattr(hosts, "console", console)
    monkeypatch.setattr(check, "console", console)
    monkeypatch.setattr(check, "ui", ui)
    monkeypatch.setattr(hosts, "print_warning", console.print)
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")

    def assess(
        host, address, domain, standard, admin, confirm, notify, service_control,
        stage=None, evidence=None,
    ):
        assert isinstance(sys.stdout, FileProxy)
        approvals.append(confirm(f"Try enabling RemoteRegistry as {role}?"))
        assert isinstance(sys.stdout, FileProxy)
        assert check._tracker.live.is_started

    monkeypatch.setattr(hosts, "autologon_check", assess)
    credentials.start_batch("secret", None)
    with redirect_stdout(output), check._tracking(1):
        check._run_step("autologon", lambda: check._run_autologon("secret"), None)
    assert f"Try enabling RemoteRegistry as {role}? [Y/n]" in Text.from_ansi(seen[0]).plain
    assert approvals == [answer.rsplit("\n", 1)[-1] in {"y", "yes", ""}]
    text = Text.from_ansi(output.getvalue()).plain
    assert f"\n\nTry enabling RemoteRegistry as {role}? [Y/n]:\n" in text
    assert "\n\n" in text.split(f"Try enabling RemoteRegistry as {role}? [Y/n]:\n", 1)[1]
    assert console.quiet is False


@pytest.mark.parametrize(
    ("role", "password_present", "service_actions", "expected_ids"),
    [
        ("Standard User", None, [], []),
        ("Standard User", False, [], []),
        ("Domain Administrator", False, [], []),
        ("Standard User", None, ["Enabled"], ["AUTOLOGON-003"]),
        ("Standard User", False, ["Started"], ["AUTOLOGON-003"]),
        ("Standard User", True, ["Enabled", "Started"], ["AUTOLOGON-003", "AUTOLOGON-001"]),
        ("Domain Administrator", None, ["Enabled", "Started"], []),
        ("Domain Administrator", True, ["Enabled", "Started"], ["AUTOLOGON-002"]),
    ],
)
def test_only_confirmed_password_or_standard_user_control_generates_findings(
    monkeypatch, tmp_path, role, password_present, service_actions, expected_ids,
):
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("std-secret", ("admin", "da-secret"))
    messages = []
    monkeypatch.setattr(hosts, "print_info", messages.append)

    def assess(
        host, address, domain, standard, admin, confirm, notify, service_control,
        stage=None, evidence=None,
    ):
        for action in service_actions:
            service_control(role, action)
        if password_present is not None:
            return autologon.AutoLogonResult(password_present, False, role, "WinRM")
        return None

    monkeypatch.setattr(hosts, "autologon_check", assess)
    hosts.run_autologon_checks("std-secret")
    assert results.finding_ids_since(0) == expected_ids
    assert results.incomplete_count() == 0
    from ad_kit.reporting import json as json_report

    exported = json_report.get_findings()
    assert [finding["id"] for finding in exported] == sorted(expected_ids)
    if "AUTOLOGON-003" in expected_ids:
        service_finding = next(f for f in exported if f["id"] == "AUTOLOGON-003")
        assert "not AutoLogon" in service_finding["description"]
        assert "192.0.2.1" in service_finding["description"]
    if password_present is not None:
        assert "registry query completed via WinRM" in messages[0]
        assert "AutoLogon enabled: No" in messages[0]
        expected_status = "present and nonempty" if password_present else "absent or empty"
        assert expected_status in messages[0]
    assert "std-secret" not in repr(exported) + repr(messages)
    assert "da-secret" not in repr(exported) + repr(messages)


@pytest.mark.parametrize("denied_operation", ["configure", "start", "read"])
def test_service_control_is_recorded_only_after_confirmed_changes(
    monkeypatch, service, denied_operation,
):
    state, _events = service
    confirmed = []
    diagnostics = []

    def denied(*_args, **_kwargs):
        raise DCERPCException(error_code=5)

    if denied_operation == "configure":
        monkeypatch.setattr(autologon.scmr, "hRChangeServiceConfigW", denied)
    elif denied_operation == "start":
        monkeypatch.setattr(autologon.scmr, "hRStartServiceW", denied)
    else:
        monkeypatch.setattr(autologon, "_registry_read", denied)
    assert autologon._service_retry(
        object(), "host", "Standard User", True, lambda _: True, diagnostics.append,
        lambda role, action: confirmed.append((role, action)),
    ) is None
    expected = {
        "configure": [],
        "start": [("Standard User", "Enabled")],
        "read": [("Standard User", "Enabled"), ("Standard User", "Started")],
    }
    assert confirmed == expected[denied_operation]
    assert state["start"] == autologon.scmr.SERVICE_DISABLED
    assert state["state"] == autologon.scmr.SERVICE_STOPPED


def test_unconfirmed_service_configuration_does_not_generate_control_event(monkeypatch, service):
    monkeypatch.setattr(autologon.scmr, "hRChangeServiceConfigW", lambda *_args, **_kwargs: None)
    confirmed = []
    assert autologon._service_retry(
        object(), "host", "Standard User", True, lambda _: True, lambda _: None,
        lambda role, action: confirmed.append((role, action)),
    ) is None
    assert confirmed == []


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("", ""),
        ("x", "[REDACTED]"),
        ("xy", "[REDACTED]"),
        ("xyz", "x[REDACTED]"),
        ("abcdefg", "ab[REDACTED]"),
        ("abcdefghi", "abc[REDACTED]"),
    ],
)
def test_password_preview_reveals_no_more_than_first_third(password, expected):
    assert autologon._password_preview(password) == expected


def test_raw_password_is_evidence_only_and_preview_is_report_only(monkeypatch, tmp_path):
    from ad_kit.reporting import json as json_report

    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("std-secret", None)
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output))
    monkeypatch.setattr(
        hosts, "autologon_check",
        lambda *_args: autologon.AutoLogonResult(
            True, False, "Standard User", "WinRM", "abc[REDACTED]", "abcdefghi"
        ),
    )
    collected = []
    original_record = hosts.record_findings

    def record(findings):
        collected.extend(findings)
        original_record(findings)

    monkeypatch.setattr(hosts, "record_findings", record)
    check._run_autologon("std-secret")
    assert "abc[REDACTED]" in json_report.get_findings()[0]["description"]
    assert "abc[REDACTED]" not in output.getvalue()
    assert "abcdefghi" not in output.getvalue()
    assert "abcdefghi" not in json_report.get_findings()[0]["description"]
    evidence = (tmp_path / "autologon-192.0.2.1.txt").read_text()
    assert "Password value: abcdefghi" in evidence
    assert "abc[REDACTED]" not in evidence


def test_stage_labels_follow_actual_service_and_winrm_operations(monkeypatch, service, winrm):
    stages = []
    evidence = []
    autologon._service_retry(
        object(), "host", "Standard User", False, lambda _: True, lambda _: None,
        stage=stages.append, evidence=evidence,
    )
    assert stages == [
        "Inspecting RemoteRegistry service (Standard User)",
        "Enabling RemoteRegistry service (Standard User)",
        "Starting RemoteRegistry service (Standard User)",
        "SMB registry read (Standard User)",
        "Restoring RemoteRegistry service (Standard User)",
    ]
    transcript = "\n".join(evidence)
    assert "scmr.hRStartServiceW(RemoteRegistry)" in transcript
    assert "RPC operation:" in transcript
    _clients, payload, _powershell = winrm
    payload["unexpected_password"] = "invalid-response"
    stages.clear()
    autologon._winrm(
        "host", "192.0.2.1", "example.test", "user", "secret", "Standard User",
        lambda _: None, stage=stages.append,
    )
    assert stages == [
        "WinRM registry read (Standard User, HTTPS/5986)",
        "WinRM registry read (Standard User, HTTP/5985)",
    ]


def test_winrm_transcript_retains_executed_script_and_full_response(winrm):
    _clients, payload, _powershell = winrm
    payload.update(password_present=True, password="discovered-secret")
    evidence = []
    result = autologon._winrm(
        "host", "192.0.2.1", "example.test", "user", "login-secret",
        "Standard User", lambda _: None, evidence=evidence,
    )
    assert result is not None and result.password == "discovered-secret"
    transcript = "\n".join(evidence)
    assert "https://host:5986/wsman" in transcript
    assert autologon._SCRIPT in transcript
    assert json.dumps(payload) in transcript
    assert "PowerShell result: completed" in transcript
    assert "login-secret" not in transcript


def test_autologon_output_uses_progress_console_and_spaced_diagnostics(monkeypatch, tmp_path):
    output = io.StringIO()
    ui = Console(file=output, force_terminal=True, width=240)
    monkeypatch.setattr(check, "ui", ui)
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("secret", None)
    seen = []

    def assess(host, address, domain, standard, admin, confirm, notify, service_control, stage, evidence):
        for label in (
            "SMB registry read", "Inspecting RemoteRegistry service", "WinRM registry read",
        ):
            stage(label)
            seen.append(check._tracker.tasks[0].description)
            notify(f"{label} diagnostic")

    monkeypatch.setattr(hosts, "autologon_check", assess)
    with redirect_stdout(output), check._tracking(1):
        check._run_step("autologon", lambda: check._run_autologon("secret"), None)
    assert seen == [
        "Running autologon: SMB registry read",
        "Running autologon: Inspecting RemoteRegistry service",
        "Running autologon: WinRM registry read",
    ]
    text = Text.from_ansi(output.getvalue()).plain
    for label in ("SMB registry read", "Inspecting RemoteRegistry service", "WinRM registry read"):
        assert f"[!] {label} diagnostic\n" in text
        assert f"0:00:00[!] {label}" not in text
    assert "\n\n" in text


def test_first_autologon_diagnostic_has_only_one_blank_after_credentials(monkeypatch, tmp_path):
    output = io.StringIO()
    ui = Console(file=output, force_terminal=False)
    monkeypatch.setattr(check, "ui", ui)
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("secret", None)

    def assess(host, address, domain, standard, admin, confirm, notify, *_args):
        notify("First route failed.")
        notify("Second route failed.")

    monkeypatch.setattr(hosts, "autologon_check", assess)
    ui.print("Provide Domain Administrator credentials? [Y/n]: n")
    ui.print()
    with redirect_stdout(output), check._tracking(1):
        check._run_step("autologon", lambda: check._run_autologon("secret"), None)
    text = output.getvalue()
    assert "[Y/n]: n\n\n[!] First route failed.\n" in text
    assert "[!] First route failed.\n\n[!] Second route failed.\n" in text


@pytest.mark.parametrize("interruption", [EOFError, KeyboardInterrupt])
def test_interrupted_service_prompt_restores_live_progress(monkeypatch, tmp_path, interruption):
    from rich.file_proxy import FileProxy

    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output, force_terminal=True))
    monkeypatch.setattr(hosts, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(hosts, "_resolve_host", lambda *_args: "192.0.2.1")
    credentials.start_batch("secret", None)

    def read_input(_prompt):
        assert not check._tracker.live.is_started
        raise interruption()

    monkeypatch.setitem(hosts.typer.confirm.__globals__, "visible_prompt_func", read_input)
    monkeypatch.setattr(
        hosts, "autologon_check",
        lambda host, address, domain, standard, admin, confirm, *_args: confirm("Enable service?"),
    )
    with redirect_stdout(output), check._tracking(1):
        with pytest.raises(hosts.typer.Abort):
            hosts._run_autologon_checks(
                "secret", output=check.ui, stage=check._autologon_stage,
                prompt_context=check._pause_tracking,
            )
        assert check._tracker.live.is_started
        assert isinstance(sys.stdout, FileProxy)
