import json

import pytest
from typer.testing import CliRunner

from ad_kit import cli
from ad_kit.commands import check, enum
from ad_kit.core import preflight


def test_preflight_reports_only_selected_missing_tools_and_inventory(monkeypatch, tmp_path):
    warnings = []
    seen = []
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "print_warning", warnings.append)
    monkeypatch.setattr(preflight, "which", lambda command: seen.append(command) or None)
    (tmp_path / "session.json").write_text(json.dumps({
        "domain_users_exported": True,
        "domain_computers_exported": False,
    }))

    preflight.check_preflight(["smb", "dns"])

    assert set(seen) == {"bloodyAD", "bloodyad"}
    assert not any("ad-kit tools install netexec" in warning for warning in warnings)
    assert any("ad-kit tools install bloodyad" in warning for warning in warnings)
    assert any("domain-computers.txt" in warning for warning in warnings)
    assert any("Domain computer collection is incomplete" in warning for warning in warnings)
    assert not any("domain-users-filtered.txt" in warning for warning in warnings)


def test_ldap_preflight_requires_domain_and_dns_server_but_not_netexec(monkeypatch, tmp_path):
    warnings = []
    seen = []
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "print_warning", warnings.append)
    monkeypatch.setattr(preflight, "which", lambda command: seen.append(command) or None)
    (tmp_path / "dc-hostnames.txt").write_text("dc.example.test")
    (tmp_path / "session.json").write_text(
        json.dumps({"domain": "example.test", "dc_ip": "192.0.2.1"})
    )

    preflight.check_preflight(["ldap"])

    assert not seen
    assert not warnings
    (tmp_path / "session.json").write_text("{}")
    preflight.check_preflight(["ldap"])
    assert any("no domain" in warning for warning in warnings)
    assert any("Domain Controller IP" in warning for warning in warnings)


def test_privileged_preflight_does_not_require_bloodyad(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "which", lambda command: seen.append(command) or command)
    (tmp_path / "session.json").write_text(json.dumps({
        "domain": "example.test", "dc_ip": "192.0.2.1", "standard_user": "alice",
    }))
    preflight.check_preflight(["privileged"])
    assert set(seen) == {"dacledit.py"}


@pytest.mark.parametrize(
    "module", ["pass-pol", "maq", "smb", "pre2k", "tombstone", "nopac", "local-admin"]
)
def test_direct_check_preflight_does_not_require_netexec(monkeypatch, tmp_path, module):
    seen = []
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "which", lambda command: seen.append(command) or command)
    (tmp_path / "session.json").write_text(json.dumps({
        "domain": "example.test", "dc_ip": "192.0.2.1", "standard_user": "alice",
    }))
    preflight.check_preflight([module])
    assert not seen


@pytest.mark.parametrize("module", ["coercion"])
def test_netexec_checks_warn_when_it_is_missing(monkeypatch, tmp_path, module):
    seen = []
    warnings = []
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "print_warning", warnings.append)
    monkeypatch.setattr(preflight, "which", lambda command: seen.append(command) or None)
    (tmp_path / "session.json").write_text(json.dumps({
        "domain": "example.test", "dc_ip": "192.0.2.1", "standard_user": "alice",
    }))
    preflight.check_preflight([module])
    assert seen == ["nxc", "netexec", "nxc", "netexec"]
    assert any("ad-kit tools install netexec" in warning for warning in warnings)


def test_netexec_check_preflight_configures_audit_mode(monkeypatch, tmp_path):
    config_dir = tmp_path / ".nxc"
    config_dir.mkdir()
    config = config_dir / "nxc.conf"
    config.write_text("[nxc]\naudit_mode =\nother = value\n")
    monkeypatch.setattr(preflight.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "which", lambda command: command)
    (tmp_path / "session.json").write_text(json.dumps({
        "domain": "example.test", "dc_ip": "192.0.2.1", "standard_user": "alice",
    }))
    preflight.check_preflight(["coercion"])
    assert config.read_text() == "[nxc]\naudit_mode = *\nother = value\n"


def test_enum_preflight_checks_only_selected_optional_tools(monkeypatch):
    seen = []
    monkeypatch.setattr(preflight, "which", lambda command: seen.append(command) or command)
    preflight.enum_preflight(collect=False, dump_ntds=True, retrieval=False)
    assert "nxc" not in seen and "secretsdump.py" in seen
    assert "rusthound-ce" not in seen and "ip" not in seen


@pytest.mark.parametrize("contents", ["[]", "{invalid json"])
def test_invalid_session_is_advisory(monkeypatch, tmp_path, contents):
    warnings = []
    monkeypatch.setattr(preflight, "ARTEFACTS_DIR", tmp_path)
    monkeypatch.setattr(preflight, "which", lambda command: command)
    monkeypatch.setattr(preflight, "print_warning", warnings.append)
    (tmp_path / "session.json").write_text(contents)
    preflight.check_preflight(["smb"])
    assert any("Cannot read assessment session" in warning for warning in warnings)


@pytest.mark.parametrize(("answer", "expected"), [("n\n", 1), ("y\n", 0)])
def test_impact_confirmation_gates_selected_checks(monkeypatch, answer, expected):
    calls = []
    monkeypatch.setattr(cli, "check_preflight", lambda modules: calls.append(("preflight", modules)))
    monkeypatch.setattr(
        check, "run_selected_checks",
        lambda modules, **_kwargs: calls.append(("run", modules)) or True,
    )
    result = CliRunner().invoke(cli.app, ["check", "ldap", "dns"], input=answer + "n\n")
    assert result.exit_code == expected
    assert "Active checks" in result.output and "dns" in result.output
    assert "manual removal" in result.output
    if expected:
        assert result.output.count("Assessment cancelled.") == 1
    assert calls == ([("preflight", ["ldap", "dns"])] + (
        [("run", ["ldap", "dns"])] if expected == 0 else []
    ))


def test_read_only_selection_does_not_prompt_or_include_excluded_impact(monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "check_preflight", lambda modules: calls.append(modules))
    monkeypatch.setattr(
        check, "run_selected_checks", lambda modules, **_kwargs: calls.append(modules) or True
    )
    result = CliRunner().invoke(cli.app, ["check", "ldap", "dns", "--exclude", "dns"], input="n\n")
    assert result.exit_code == 0, result.output
    assert "temporary DNS record" not in result.output
    assert "Continue with these checks?" not in result.output
    assert calls == [["ldap"], ["ldap"]]


@pytest.mark.parametrize(
    ("args", "successful", "answer", "retrieve"),
    [
        (["check", "all"], True, "\n", True),
        (["check", "ldap"], True, "n\n", False),
        (["check", "ldap", "smb"], False, "y\n", True),
    ],
)
def test_scp_directory_prompt_follows_check_completion(
    monkeypatch, tmp_path, args, successful, answer, retrieve
):
    events = []
    monkeypatch.setattr(cli, "check_preflight", lambda *_args: None)
    monkeypatch.setattr(cli, "confirm_check_impact", lambda *_args: True)
    monkeypatch.setattr(
        check, "run_checks", lambda **_kwargs: events.append("checks") or successful
    )
    monkeypatch.setattr(
        check, "run_selected_checks",
        lambda *_args, **_kwargs: events.append("checks") or successful,
    )
    monkeypatch.setattr(cli, "get_artefacts_dir", lambda: tmp_path / "ad-kit")
    monkeypatch.setattr(
        cli, "generate_scp_command",
        lambda paths, *, recursive: events.append((paths, recursive)),
    )

    result = CliRunner().invoke(cli.app, args, input=answer)

    assert result.exit_code == (0 if successful else 1), result.output
    assert "Generate SCP command to retrieve the entire ad-kit directory?" in result.output
    assert events == ["checks"] + ([([tmp_path / "ad-kit"], True)] if retrieve else [])


def test_declining_ntds_impact_cancels_before_domain_discovery(monkeypatch):
    prompts = iter(["192.0.2.1", "alice", "secret", "admin", "admin-secret"])
    confirms = iter([True, True, False, True, False, False])
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(
        enum, "identify_domain_controller", lambda _dc: pytest.fail("domain discovery ran")
    )
    assert enum.run_enumeration() is False
