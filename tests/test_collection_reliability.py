from contextlib import contextmanager
from pathlib import Path

import pytest
from impacket.ldap.ldapasn1 import SearchResultEntry

from ad_kit.checks import privileged_excessive
from ad_kit.commands import enum
from ad_kit.commands.checks import policy, unauthenticated
from ad_kit.core.exceptions import ADKitError, CheckExecutionError
from ad_kit.core.privileged import PRIVILEGED_GROUPS


@contextmanager
def no_progress(_message):
    yield


def _account_entry(name):
    entry = SearchResultEntry()
    entry["objectName"] = f"CN={name},DC=example,DC=test"
    attribute = entry["attributes"].getComponentType().clone()
    attribute["type"] = "sAMAccountName"
    attribute["vals"].setComponentByPosition(0, name.encode())
    entry["attributes"].setComponentByPosition(0, attribute)
    return entry


@pytest.mark.parametrize("failure", ["search", "empty", "malformed"])
def test_user_export_failure_does_not_replace_old_files(monkeypatch, tmp_path, failure):
    old_users = tmp_path / "domain-users.txt"
    old_filtered = tmp_path / "domain-users-filtered.txt"
    old_users.write_text("old-user\n")
    old_filtered.write_text("old-filtered\n")
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: tmp_path)

    def search(*_args):
        if failure == "search":
            raise CheckExecutionError("users", [], stderr="LDAP failed")
        return ([_account_entry("")] if failure == "malformed" else []), "dc"

    monkeypatch.setattr(enum, "authenticated_ldap_search", search)
    with pytest.raises((RuntimeError, CheckExecutionError)) as error:
        enum.export_domain_users("dc", "user", "secret", set(), "example.test")
    assert "secret" not in str(error.value)
    assert old_users.read_text() == "old-user\n"
    assert old_filtered.read_text() == "old-filtered\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "domain-users-filtered.txt", "domain-users.txt",
    ]


def test_successful_user_export_replaces_files_and_filters(monkeypatch, tmp_path):
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: tmp_path)
    (tmp_path / "domain-users.txt").write_text("old\n")
    (tmp_path / "domain-users-filtered.txt").write_text("old\n")

    def search(*_args):
        return [_account_entry("Alice"), _account_entry("test-user")], "dc"

    monkeypatch.setattr(enum, "authenticated_ldap_search", search)
    assert enum.export_domain_users("dc", "user", "secret", {"test-user"}, "example.test") == (2, 1)
    assert (tmp_path / "domain-users.txt").read_text().splitlines() == ["Alice", "test-user"]
    assert (tmp_path / "domain-users-filtered.txt").read_text().splitlines() == ["Alice"]


@pytest.mark.parametrize("failure", ["search", "malformed"])
def test_unconfirmed_computer_export_preserves_old_file(monkeypatch, tmp_path, failure):
    output = tmp_path / "domain-computers.txt"
    output.write_text("OLD.EXAMPLE.TEST\n")
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: tmp_path)
    def search(*_args):
        if failure == "search":
            raise CheckExecutionError("computers", [], stderr="LDAP failed")
        return [_account_entry("")], "dc"

    monkeypatch.setattr(enum, "authenticated_ldap_search", search)
    with pytest.raises((RuntimeError, CheckExecutionError)) as error:
        enum.export_domain_computers("example.test", "dc", "user", "secret")
    assert "secret" not in str(error.value)
    assert output.read_text() == "OLD.EXAMPLE.TEST\n"


@pytest.mark.parametrize(
    ("names", "expected"),
    [(["HOST01$"], ["HOST01.EXAMPLE.TEST"]), ([], [])],
)
def test_confirmed_computer_export(monkeypatch, tmp_path, names, expected):
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        enum, "authenticated_ldap_search",
        lambda *_args: ([_account_entry(name) for name in names], "dc"),
    )
    assert enum.export_domain_computers("example.test", "dc", "user", "secret") == (
        len(expected), 0
    )
    assert (tmp_path / "domain-computers.txt").read_text().splitlines() == expected


def test_computer_export_uses_dns_hostname_and_reports_unusable_entries(monkeypatch, tmp_path):
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: tmp_path)
    with_dns = _account_entry("bad_name$")
    attribute = with_dns["attributes"].getComponentType().clone()
    attribute["type"] = "dNSHostName"
    attribute["vals"].setComponentByPosition(0, b"server.other.example")
    with_dns["attributes"].append(attribute)
    monkeypatch.setattr(
        enum, "authenticated_ldap_search",
        lambda *_args: ([with_dns, _account_entry("bad_host$"), _account_entry("HOST01$")], "dc"),
    )
    assert enum.export_domain_computers("example.test", "dc", "user", "secret") == (2, 1)
    assert (tmp_path / "domain-computers.txt").read_text().splitlines() == [
        "HOST01.EXAMPLE.TEST", "SERVER.OTHER.EXAMPLE",
    ]


def test_computer_export_preserves_old_file_if_replacement_fails(monkeypatch, tmp_path):
    output = tmp_path / "domain-computers.txt"
    output.write_text("OLD.EXAMPLE.TEST\n")
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        enum, "authenticated_ldap_search",
        lambda *_args: ([_account_entry("HOST01$")], "dc"),
    )

    def failed_replace(_path, _target):
        raise OSError("replacement failed")

    monkeypatch.setattr(Path, "replace", failed_replace)
    with pytest.raises(OSError, match="replacement failed"):
        enum.export_domain_computers("example.test", "dc", "user", "secret")
    assert output.read_text() == "OLD.EXAMPLE.TEST\n"


@pytest.mark.parametrize(
    ("runner", "session"),
    [
        (unauthenticated.run_smb_checks, {"domain_computers_exported": False}),
        (policy.run_local_admin_checks, {"domain_computers_exported": False}),
        (unauthenticated.run_asreproast_checks, {"domain_users_exported": False}),
    ],
)
def test_incomplete_inventory_blocks_dependent_checks(monkeypatch, runner, session):
    module = policy if runner == policy.run_local_admin_checks else unauthenticated
    monkeypatch.setattr(module, "require_session", lambda: session)
    with pytest.raises(ADKitError, match="collection was not completed"):
        runner("secret")


def test_user_collection_is_saved_before_computer_failure(monkeypatch):
    prompts = iter(["192.0.2.1", "tester", "secret"])
    confirms = iter([True, False, False, False])
    saved = []
    errors = []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    monkeypatch.setattr(enum, "validate_credentials", lambda *_args: (True, False))
    monkeypatch.setattr(enum, "enumerate_domain_controllers", lambda *_args: [("DC01.EXAMPLE.TEST", "192.0.2.1")])
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: saved.append(data.copy()))
    monkeypatch.setattr(enum, "progress", no_progress)
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))

    def failed_computers(*_args):
        raise RuntimeError("Computer export failed")

    monkeypatch.setattr(enum, "export_domain_computers", failed_computers)
    monkeypatch.setattr(enum, "print_error", errors.append)
    assert enum.run_enumeration() is False
    assert saved[0]["excluded_users"] == ["tester"]
    assert saved[-1]["domain_users_exported"] is True
    assert saved[-1]["domain_users_filtered_count"] == 1
    assert saved[-1]["domain_computers_exported"] is False
    assert errors == ["Computer export failed"]


def test_partial_computer_export_is_saved_as_incomplete(monkeypatch):
    prompts = iter(["192.0.2.1", "tester", "secret"])
    confirms = iter([True, False, False, False])
    saved, warnings = [], []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    monkeypatch.setattr(enum, "validate_credentials", lambda *_args: (True, False))
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda *_args: [("DC01.EXAMPLE.TEST", "192.0.2.1")],
    )
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: saved.append(data.copy()))
    monkeypatch.setattr(enum, "progress", no_progress)
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (3, 1))
    monkeypatch.setattr(enum, "print_summary", lambda _data: None)
    monkeypatch.setattr(enum, "print_warning", warnings.append)
    assert enum.run_enumeration() is False
    assert saved[-1]["domain_computers_count"] == 3
    assert saved[-1]["domain_computers_skipped"] == 1
    assert saved[-1]["domain_computers_exported"] is False
    assert any("inventory is incomplete" in warning for warning in warnings)


def test_privileged_check_does_not_read_stale_users(monkeypatch, tmp_path):
    (tmp_path / "domain-users-filtered.txt").write_text("stale\n" * 10)
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {
        "domain": "example.test", "domain_users_exported": False, "domain_users_filtered_count": 10,
    })
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members_with_types",
        lambda *_args: ({group: [] for group in PRIVILEGED_GROUPS},
                        {group: [] for group in PRIVILEGED_GROUPS}),
    )
    commands = []

    def search(name, *_args, **_kwargs):
        commands.append(name)
        if name == "privileged-enabled-users":
            from impacket.ldap.ldapasn1 import SearchResultEntry

            entry = SearchResultEntry()
            entry["objectName"] = "CN=fresh,DC=example"
            attribute = entry["attributes"].getComponentType().clone()
            attribute["type"] = "sAMAccountName"
            attribute["vals"].setComponentByPosition(0, b"fresh")
            entry["attributes"].setComponentByPosition(0, attribute)
            return [entry], "dc"
        pytest.fail(f"Unexpected command: {name}")

    monkeypatch.setattr(privileged_excessive, "authenticated_ldap_search", search)
    result, _ = privileged_excessive.privileged_excessive_check("dc", "user", "secret")
    assert result["enabled_users"] == 1
    assert commands == ["privileged-enabled-users"]
