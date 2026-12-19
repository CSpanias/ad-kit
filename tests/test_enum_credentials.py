import io
import json
import shlex
import subprocess
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from impacket.ldap.ldapasn1 import SearchResultEntry
from rich.console import Console

from ad_kit.commands import enum
from ad_kit.core import util
from ad_kit.core.exceptions import CheckExecutionError

NTDS_RECORD = (
    "example.test\\alice:1105:aad3b435b51404eeaad3b435b51404ee:"
    "0123456789abcdef0123456789abcdef::: (status=Enabled)\n"
)


def ldap_entry(dn, **values):
    entry = SearchResultEntry()
    entry["objectName"] = dn
    for name, value in values.items():
        attribute = entry["attributes"].getComponentType().clone()
        attribute["type"] = name
        attribute["vals"].setComponentByPosition(0, value.encode())
        entry["attributes"].append(attribute)
    return entry


def test_identify_domain_controller_uses_rootdse_and_closes_connection(monkeypatch):
    class Connection:
        closed = False

        def search(self, **kwargs):
            assert kwargs["searchBase"] == "" and kwargs["scope"] == 0
            return [ldap_entry(
                "", dnsHostName="dc01.example.test",
                defaultNamingContext="DC=example,DC=test",
            )]

        def close(self):
            self.closed = True

    connection = Connection()
    monkeypatch.setattr(enum, "LDAPConnection", lambda *_args, **_kw: connection)
    assert enum.identify_domain_controller("192.0.2.1") == ("DC01", "EXAMPLE.TEST")
    assert connection.closed


def test_identify_domain_controller_rejects_mismatched_rootdse(monkeypatch):
    class Connection:
        closed = False

        def search(self, **_kwargs):
            return [ldap_entry(
                "", dnsHostName="dc01.other.test", defaultNamingContext="DC=example,DC=test",
            )]

        def close(self):
            self.closed = True

    connection = Connection()
    monkeypatch.setattr(enum, "LDAPConnection", lambda *_args, **_kw: connection)
    with pytest.raises(RuntimeError, match="outside the discovered domain"):
        enum.identify_domain_controller("192.0.2.1")
    assert connection.closed


def test_alternate_dc_checks_domain_before_retry(monkeypatch):
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: "192.0.2.2")
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC02", "OTHER.TEST"))
    with pytest.raises(RuntimeError, match="different domain"):
        enum.prompt_alternate_dc("192.0.2.1", "example.test")


def test_alternate_dc_declined_does_not_discover_or_authenticate(monkeypatch):
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(
        enum, "identify_domain_controller", lambda *_args: pytest.fail("unexpected discovery")
    )
    assert enum.prompt_alternate_dc("192.0.2.1", "example.test") is None


def test_dc_enumeration_uses_ldap_and_selected_dns(monkeypatch):
    queries = []
    monkeypatch.setattr(enum, "authenticated_ldap_search", lambda *args, **_kw: (
        [ldap_entry("CN=DC01", dNSHostName="dc01.example.test")], ""
    ))
    monkeypatch.setattr(
        enum, "_resolve_host",
        lambda *args: queries.append(args) or "192.0.2.10",
    )
    assert enum.enumerate_domain_controllers("192.0.2.1", "example.test", "user", "secret") == [
        ("DC01.EXAMPLE.TEST", "192.0.2.10")
    ]
    assert queries == [("DC01.EXAMPLE.TEST", "192.0.2.1", "example.test")]


def test_dc_enumeration_does_not_ignore_dns_errors(monkeypatch):
    monkeypatch.setattr(enum, "authenticated_ldap_search", lambda *_args, **_kw: (
        [ldap_entry("CN=DC01", dNSHostName="dc01.example.test")], ""
    ))
    def fail(*_args):
        raise OSError("DNS failed")
    monkeypatch.setattr(enum, "_resolve_host", fail)
    with pytest.raises(OSError, match="DNS failed"):
        enum.enumerate_domain_controllers("192.0.2.1", "example.test", "user", "secret")


@pytest.mark.parametrize("privileged", [True, False])
def test_validate_credentials_checks_nested_and_primary_privileged_groups(monkeypatch, privileged):
    monkeypatch.setattr(enum, "validate_ldap_credentials", lambda *_args: "valid")
    monkeypatch.setattr(enum, "domain_sid", lambda *_args: "S-1-5-21-1-2-3")
    queries = []

    def search(name, _dc, _domain, _user, _password, query, attributes, **kwargs):
        queries.append((name, query, attributes, kwargs))
        if name == "enum-privileged-groups":
            return [ldap_entry("CN=Domain Admins,CN=Users,DC=example,DC=test")], ""
        return ([ldap_entry("CN=alice,DC=example,DC=test")] if privileged else []), ""

    monkeypatch.setattr(enum, "authenticated_ldap_search", search)
    assert enum.validate_credentials("192.0.2.1", "example.test", "alice", "secret") == (
        True, privileged
    )
    assert "(objectSid=S-1-5-21-1-2-3-512)" in queries[0][1]
    assert "(objectSid=S-1-5-32-544)" in queries[0][1]
    assert queries[0][3]["binary_sid_filter"] is True
    assert "memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins" in queries[1][1]
    assert "(primaryGroupID=512)" in queries[1][1]
    assert "(sAMAccountName=alice)" in queries[1][1]


@pytest.mark.parametrize("status", ["invalid", "locked", "unknown"])
def test_validation_failure_does_not_infer_success(monkeypatch, status):
    monkeypatch.setattr(enum, "validate_ldap_credentials", lambda *_args: status)
    monkeypatch.setattr(enum, "domain_sid", lambda *_args: pytest.fail("unexpected LDAP query"))
    if status == "invalid":
        assert enum.validate_credentials("192.0.2.1", "example.test", "alice", "secret") == (
            False, False
        )
    else:
        with pytest.raises(RuntimeError, match="LDAP credential validation"):
            enum.validate_credentials("192.0.2.1", "example.test", "alice", "secret")


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ([], "not_found"),
        ([ldap_entry("CN=alice", sAMAccountName="alice", userAccountControl="512")],
         "found_enabled"),
        ([ldap_entry("CN=alice", sAMAccountName="alice", userAccountControl="514")],
         "found_disabled"),
    ],
)
def test_standard_user_directory_lookup_uses_provided_bind_account(
    monkeypatch, rows, expected
):
    calls = []

    def search(*args, **kwargs):
        calls.append((args, kwargs))
        return rows, "DC01"

    monkeypatch.setattr(enum, "authenticated_ldap_search", search)
    assert enum.lookup_standard_user_status(
        "192.0.2.1", "example.test", "EXAMPLE\\alice", "admin", "admin-secret"
    ) == expected
    args, _kwargs = calls[0]
    assert args[:5] == (
        "enum-standard-user-lookup",
        "192.0.2.1",
        "example.test",
        "admin",
        "admin-secret",
    )
    assert "(sAMAccountName=alice)" in args[5]


def test_missing_privileged_groups_does_not_mark_user_unprivileged(monkeypatch):
    monkeypatch.setattr(enum, "validate_ldap_credentials", lambda *_args: "valid")
    monkeypatch.setattr(enum, "domain_sid", lambda *_args: "S-1-5-21-1-2-3")
    monkeypatch.setattr(enum, "authenticated_ldap_search", lambda *_args, **_kw: ([], ""))
    with pytest.raises(RuntimeError, match="did not return any privileged groups"):
        enum.validate_credentials("192.0.2.1", "example.test", "alice", "secret")


@pytest.mark.parametrize("retry", [True, False])
def test_standard_user_password_retry_uses_corrected_credentials(monkeypatch, retry):
    output = io.StringIO()
    console = Console(file=output, width=160)
    prompts = iter(["192.0.2.1", "alice", "wrong", "correct"])
    validations, downstream, saved = [], [], []

    def prompt(label, **kwargs):
        if label == "Enter the Standard User password":
            assert kwargs["hide_input"] is True
        console.print(f"{label}: [input]")
        return next(prompts)

    def confirm(label, **kwargs):
        choices = {
            "Validate Standard User account?": True,
            "Validate Domain Admin account?": False,
            "Run RustHound collection?": False,
            "Generate SCP retrieval command?": False,
            "Try again?": retry,
            "Try authentication on another Domain Controller?": False,
        }
        if label == "Try again?":
            assert kwargs["default"] is True
        console.print(f"{label} {'yes' if choices[label] else 'no'}")
        return choices[label]

    def validate(dc, _domain, username, password):
        validations.append((dc, username, password))
        return password == "correct", False

    def controllers(dc, _domain, username, password):
        downstream.append((dc, username, password))
        return [("DC01.EXAMPLE.TEST", "192.0.2.1")]

    monkeypatch.setattr(enum, "console", console)
    monkeypatch.setattr(enum, "print_error", lambda message: console.print(message))
    monkeypatch.setattr(enum.typer, "prompt", prompt)
    monkeypatch.setattr(enum.typer, "confirm", confirm)
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    monkeypatch.setattr(enum, "validate_credentials", validate)
    monkeypatch.setattr(enum, "enumerate_domain_controllers", controllers)
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: saved.append(data.copy()))
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (1, 0))
    monkeypatch.setattr(enum, "print_summary", lambda _data: None)

    assert enum.run_enumeration() is retry
    assert validations == [("192.0.2.1", "alice", "wrong")] + (
        [("192.0.2.1", "alice", "correct")] if retry else []
    )
    assert downstream == ([("192.0.2.1", "alice", "correct")] if retry else [])
    assert bool(saved) is retry
    text = output.getvalue()
    answer = "yes" if retry else "no"
    assert f"Standard user LDAP authentication failed.\n\nTry again? {answer}\n\n" in text
    if retry:
        assert "Try again? yes\n\nEnter the Standard User password:" in text
    assert "wrong" not in text and "correct" not in text


@pytest.mark.parametrize("standard_failure", ["invalid", "ldap-error"])
def test_failed_standard_user_can_continue_with_validated_admin(
    monkeypatch, tmp_path, standard_failure
):
    prompts = iter(["192.0.2.1", "alice", "standard-secret", "admin", "admin-secret"])
    confirms = {
        "Validate Standard User account?": True,
        "Validate Domain Admin account?": True,
        "Run RustHound collection?": False,
        "Dump NTDS hashes?": False,
        "Generate SCP retrieval command?": False,
        "Try again?": False,
        "Try authentication on another Domain Controller?": False,
    }
    validations, downstream, errors, warnings, saved, lookups = [], [], [], [], [], []

    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda label, **_kwargs: confirms[label])
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))

    def validate(_dc, _domain, username, _password):
        validations.append(username)
        if username == "alice":
            if standard_failure == "ldap-error":
                raise CheckExecutionError("ldap-validation", [], stderr="LDAP access denied")
            return False, False
        return True, True

    def controllers(_dc, _domain, username, password):
        downstream.append((username, password))
        return [("DC01.EXAMPLE.TEST", "192.0.2.1")]

    monkeypatch.setattr(enum, "validate_credentials", validate)

    def search(*args, **kwargs):
        lookups.append((args, kwargs))
        return [
            ldap_entry(
                "CN=alice,DC=example,DC=test",
                sAMAccountName="alice",
                userAccountControl="512",
            )
        ], "DC01"

    monkeypatch.setattr(enum, "authenticated_ldap_search", search)
    monkeypatch.setattr(enum, "enumerate_domain_controllers", controllers)
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: saved.append(data.copy()))
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (1, 0))
    monkeypatch.setattr(enum, "print_summary", lambda _data: None)
    monkeypatch.setattr(enum, "print_error", errors.append)
    monkeypatch.setattr(enum, "print_warning", warnings.append)
    monkeypatch.setattr(util, "ARTEFACTS_DIR", tmp_path / "ad-kit")

    assert enum.run_enumeration() is True
    assert validations == ["alice", "admin"]
    assert downstream == [("admin", "admin-secret")]
    assert saved[-1]["standard_user_validated"] is False
    assert saved[-1]["da_validated"] is True
    assert saved[-1]["standard_user_directory_status"] == "found_enabled"
    assert len(lookups) == 1
    assert lookups[0][0][3:5] == ("admin", "admin-secret")
    assert any("only if the provided privileged account validates" in item for item in warnings)
    if standard_failure == "ldap-error":
        assert any("LDAP access denied" in item for item in errors)
    else:
        assert "Standard user LDAP authentication failed." in errors


def test_privileged_standard_user_is_rejected_without_retry(monkeypatch):
    prompts = iter(["192.0.2.1", "alice", "secret"])
    confirms = iter([True, False, False, False])
    errors = []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    monkeypatch.setattr(enum, "validate_credentials", lambda *_args: (True, True))
    monkeypatch.setattr(enum, "print_error", errors.append)
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda *_args: pytest.fail("A privileged standard user must not be used for enumeration"),
    )
    assert enum.run_enumeration() is False
    assert errors == ["Standard user belongs to a privileged LDAP group."]


@pytest.mark.parametrize(
    "admin_result",
    [
        (False, False),
        (True, False),
        None,
    ],
)
def test_failed_admin_validation_continues_with_standard_user(monkeypatch, tmp_path, admin_result):
    prompts = iter(["192.0.2.1", "alice", "secret", "admin", "admin-secret"])
    confirms = iter([True, True, False, True, False])
    messages = []
    calls = []

    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    def validate(_dc, _domain, user, _password):
        calls.append(user)
        if user == "alice":
            return True, False
        if admin_result is None:
            raise CheckExecutionError("privilege-validation", [], stderr="LDAP validation failed")
        return admin_result

    monkeypatch.setattr(enum, "validate_credentials", validate)
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda _dc, _domain, user, _password: (
            [("DC01.EXAMPLE.TEST", "192.0.2.1")] if user == "alice" else []
        ),
    )
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(util, "ARTEFACTS_DIR", tmp_path / "ad-kit")
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (1, 0))
    monkeypatch.setattr(enum, "print_summary", lambda _data: None)
    monkeypatch.setattr(enum, "print_warning", messages.append)

    assert enum.run_enumeration() is False

    session_text = (tmp_path / "ad-kit" / "session.json").read_text(encoding="utf-8")
    session = json.loads(session_text)
    assert len(calls) == 2
    assert session["standard_user_validated"] is True
    assert session["da_validated"] is False
    assert session["domain_users_exported"] is True
    assert session["domain_computers_exported"] is True
    assert session["dc_controllers"] == [{"hostname": "DC01.EXAMPLE.TEST", "ip": "192.0.2.1"}]
    assert session["ntds_dumped"] is False
    assert "secret" not in session_text
    assert any("Continuing enumeration" in message for message in messages)
    assert any("NTDS dump skipped" in message for message in messages)


def test_failed_admin_validation_without_standard_user_stops(monkeypatch):
    prompts = iter(["192.0.2.1", "admin", "secret"])
    confirms = iter([False, True, False, False, False])
    saved = []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    monkeypatch.setattr(enum, "validate_credentials", lambda *_args: (False, False))
    monkeypatch.setattr(enum, "prompt_alternate_dc", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", saved.append)
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda *_args: pytest.fail("Enumeration should stop without a validated account"),
    )
    assert enum.run_enumeration() is False
    assert saved == []


def test_failed_admin_validation_retries_only_on_approved_alternate_dc(monkeypatch):
    prompts = iter(["192.0.2.1", "admin", "secret", "192.0.2.2"])
    confirms = {
        "Validate Standard User account?": False,
        "Validate Domain Admin account?": True,
        "Run RustHound collection?": False,
        "Dump NTDS hashes?": False,
        "Generate SCP retrieval command?": False,
        "Try authentication on another Domain Controller?": True,
    }
    calls, saved = [], []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda label, **_kwargs: confirms[label])
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(
        enum, "identify_domain_controller",
        lambda dc: ("DC01" if dc == "192.0.2.1" else "DC02", "EXAMPLE.TEST"),
    )

    def validate(dc, _domain, _username, _password):
        calls.append(dc)
        return (dc == "192.0.2.2", dc == "192.0.2.2")

    monkeypatch.setattr(enum, "validate_credentials", validate)
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda dc, *_args: [("DC02.EXAMPLE.TEST", dc)],
    )
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: saved.append(data.copy()))
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (1, 0))
    monkeypatch.setattr(enum, "print_summary", lambda _data: None)
    assert enum.run_enumeration() is True
    assert calls == ["192.0.2.1", "192.0.2.2"]
    assert saved[-1]["dc_ip"] == "192.0.2.2"
    assert saved[-1]["dc_hostname"] == "DC02.EXAMPLE.TEST"


def test_standard_user_alternate_dc_is_used_for_admin_and_enumeration(monkeypatch):
    prompts = iter(["192.0.2.1", "alice", "secret", "admin", "admin-secret", "192.0.2.2"])
    confirms = {
        "Validate Standard User account?": True,
        "Validate Domain Admin account?": True,
        "Run RustHound collection?": False,
        "Dump NTDS hashes?": False,
        "Generate SCP retrieval command?": False,
        "Try again?": False,
        "Try authentication on another Domain Controller?": True,
    }
    calls, saved = [], []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda label, **_kwargs: confirms[label])
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(
        enum, "identify_domain_controller",
        lambda dc: ("DC01" if dc == "192.0.2.1" else "DC02", "EXAMPLE.TEST"),
    )

    def validate(dc, _domain, username, _password):
        calls.append((dc, username))
        return dc == "192.0.2.2", username == "admin"

    monkeypatch.setattr(enum, "validate_credentials", validate)
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda dc, *_args: [("DC02.EXAMPLE.TEST", dc)],
    )
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: saved.append(data.copy()))
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (1, 0))
    monkeypatch.setattr(enum, "print_summary", lambda _data: None)
    assert enum.run_enumeration() is True
    assert calls == [
        ("192.0.2.1", "alice"), ("192.0.2.2", "alice"), ("192.0.2.2", "admin")
    ]
    assert saved[-1]["dc_ip"] == "192.0.2.2"
    assert saved[-1]["standard_user_validated"] is True
    assert saved[-1]["da_validated"] is True


def test_locked_admin_does_not_offer_another_attempt(monkeypatch):
    prompts = iter(["192.0.2.1", "admin", "secret"])
    confirms = iter([False, True, False, False, False])
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    def locked(*_args):
        raise enum.AccountLockedError("account locked")
    monkeypatch.setattr(enum, "validate_credentials", locked)
    monkeypatch.setattr(
        enum, "prompt_alternate_dc", lambda *_args: pytest.fail("locked account retry")
    )
    assert enum.run_enumeration() is False


def test_enumeration_prompts_are_separated(monkeypatch):
    output = io.StringIO()
    console = Console(file=output)
    monkeypatch.setattr(enum, "console", console)
    monkeypatch.setattr(enum, "print_section", lambda *_args: console.print("Configuration\n"))
    monkeypatch.setattr(
        enum.typer, "prompt", lambda label, **_kwargs: console.print(f"{label}: input") or "test"
    )
    responses = iter([True, True, True, True, False])
    monkeypatch.setattr(
        enum.typer, "confirm",
        lambda label, **_kwargs: console.print(f"{label} yes") or next(responses),
    )
    monkeypatch.setattr(enum, "enum_preflight", lambda **_kwargs: None)
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: False)
    monkeypatch.setattr(enum, "print_warning", lambda message: console.print(message))

    assert enum.run_enumeration() is False
    text = output.getvalue()
    for preceding, following in [
        ("Domain Controller IP Address: input", "Validate Standard User account?"),
        ("Validate Standard User account? yes", "Standard User Username:"),
        ("Enter the Standard User password: input", "Validate Domain Admin account?"),
        ("Validate Domain Admin account? yes", "Domain Admin Username:"),
        ("Domain Admin Password: input", "Run RustHound collection?"),
        ("Run RustHound collection? yes", "Dump NTDS hashes?"),
        ("Dump NTDS hashes? yes", "Generate SCP retrieval command?"),
    ]:
        assert f"{preceding}\n\n{following}" in text
    assert "Standard User Username: input\nEnter the Standard User password:" in text
    assert "Domain Admin Username: input\nDomain Admin Password:" in text


def test_scp_retrieval_selects_interface_and_quotes_actual_paths(monkeypatch, tmp_path):
    output = []
    warnings = []
    selections = iter([99, 2])
    files = [tmp_path / "blood hound.zip", tmp_path / "EXAMPLE.TEST.ntds"]
    monkeypatch.setattr(util.getpass, "getuser", lambda: "tester")
    if util.os.name == "posix":
        import pwd

        monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_name="tester"))
    monkeypatch.setattr(util, "print_section", lambda *_args: None)
    monkeypatch.setattr(util, "print_info", output.append)
    monkeypatch.setattr(util, "print_warning", warnings.append)
    monkeypatch.setattr(util.console, "print", lambda text="", **_kwargs: output.append(text))
    monkeypatch.setattr(util.typer, "prompt", lambda *_args, **_kwargs: next(selections))
    monkeypatch.setattr(
        util.subprocess, "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, stdout=json.dumps([
            {"ifname": "lo", "flags": ["UP"], "addr_info": [
                {"family": "inet", "local": "127.0.0.1"},
            ]},
            {"ifname": "eth0", "flags": ["UP"], "addr_info": [
                {"family": "inet", "local": "192.0.2.10"},
                {"family": "inet6", "local": "2001:db8::10"},
            ]},
        ])),
    )

    util.generate_scp_command(files)

    command = next(line for line in output if line.startswith("scp "))
    assert shlex.split(command) == [
        "scp", *[f"tester@[2001:db8::10]:{path.resolve()}" for path in files], "./",
    ]
    assert any("eth0: 192.0.2.10" in line for line in output)
    assert any("eth0: 2001:db8::10" in line for line in output)
    assert len(warnings) == 1
    assert "current OS user" in " ".join(output)


def test_scp_retrieval_reports_missing_files_and_interface_errors(monkeypatch, tmp_path):
    warnings = []
    monkeypatch.setattr(util, "print_section", lambda *_args: None)
    monkeypatch.setattr(util, "print_warning", warnings.append)
    monkeypatch.setattr(
        util.subprocess, "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(FileNotFoundError("ip not found")),
    )
    util.generate_scp_command([])
    util.generate_scp_command([tmp_path / "current.zip"])
    assert "No BloodHound ZIP or NTDS files" in warnings[0]
    assert "Unable to identify network interfaces" in warnings[1]


def test_scp_directory_retrieval_is_recursive_and_quotes_path(monkeypatch, tmp_path):
    output = []
    directory = tmp_path / "space in path" / "ad-kit"
    monkeypatch.setattr(util.getpass, "getuser", lambda: "tester")
    if util.os.name == "posix":
        import pwd

        monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_name="tester"))
    monkeypatch.setattr(util, "print_section", lambda *_args: None)
    monkeypatch.setattr(util, "print_info", output.append)
    monkeypatch.setattr(util.console, "print", lambda text="", **_kwargs: output.append(text))
    monkeypatch.setattr(util.typer, "prompt", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(
        util.subprocess, "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, stdout=json.dumps([
            {"ifname": "eth0", "flags": ["UP"], "addr_info": [
                {"family": "inet6", "local": "2001:db8::10"},
            ]},
        ])),
    )

    util.generate_scp_command([directory], recursive=True)

    command = next(line for line in output if line.startswith("scp "))
    assert shlex.split(command) == [
        "scp", "-r", f"tester@[2001:db8::10]:{directory.resolve()}", "./",
    ]


@pytest.mark.parametrize(
    ("collection_succeeded", "dump_succeeded"),
    [(True, True), (False, True), (True, False)],
)
def test_enumeration_retrieves_only_current_run_files(
    monkeypatch, tmp_path, collection_succeeded, dump_succeeded
):
    prompts = iter(["192.0.2.1", "alice", "secret", "admin", "admin-secret"])
    confirms = iter([True, True, True, True, True])
    output_dir = tmp_path / "ad-kit"
    output_dir.mkdir()
    (output_dir / "old.zip").write_text("stale")
    (output_dir / "OTHER.TEST.ntds").write_text("stale")
    (output_dir / "EXAMPLE.TEST.ntds").write_text("old")
    captured, sessions, attempted_dcs = [], [], []
    monkeypatch.setattr(enum.typer, "prompt", lambda *_args, **_kwargs: next(prompts))
    monkeypatch.setattr(enum.typer, "confirm", lambda *_args, **_kwargs: next(confirms))
    monkeypatch.setattr(enum, "confirm_enum_impact", lambda **_kwargs: True)
    monkeypatch.setattr(enum, "identify_domain_controller", lambda _dc: ("DC01", "EXAMPLE.TEST"))
    monkeypatch.setattr(
        enum, "validate_credentials",
        lambda _dc, _domain, username, _password: (True, username == "admin"),
    )
    monkeypatch.setattr(
        enum, "enumerate_domain_controllers",
        lambda *_args: [("DC02.EXAMPLE.TEST", "192.0.2.2"), ("DC01.EXAMPLE.TEST", "192.0.2.1")],
    )
    monkeypatch.setattr(enum, "write_results", lambda *_args: None)
    monkeypatch.setattr(enum, "save_session", lambda data: sessions.append(data.copy()))
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "get_artefacts_dir", lambda: output_dir)
    monkeypatch.setattr(enum, "export_domain_users", lambda *_args: (2, 1))
    monkeypatch.setattr(enum, "export_domain_computers", lambda *_args: (1, 0))
    monkeypatch.setattr(enum, "print_summary", lambda *_args: None)
    monkeypatch.setattr(enum, "generate_scp_command", lambda files: captured.extend(files))

    def collect(*_args):
        (output_dir / "current.zip").write_text("new")
        return collection_succeeded

    def dump(command, **kwargs):
        attempted_dcs.append(command[1].rsplit("@", 1)[-1])
        (kwargs["cwd"] / "EXAMPLE.TEST.ntds").write_text(NTDS_RECORD)
        return subprocess.CompletedProcess(
            command, 0 if dump_succeeded else 1, stdout="", stderr=""
        )

    monkeypatch.setattr(enum, "run_rusthound", collect)
    monkeypatch.setattr(subprocess, "run", dump)
    assert enum.run_enumeration() is (collection_succeeded and dump_succeeded)
    expected = []
    if collection_succeeded:
        expected.append(output_dir / "current.zip")
    if dump_succeeded:
        expected.append(output_dir / "EXAMPLE.TEST.ntds")
    assert captured == expected
    assert sessions[-1]["ntds_attempted"] is True
    assert sessions[-1]["dc_controllers"] == [
        {"hostname": "DC02.EXAMPLE.TEST", "ip": "192.0.2.2"},
        {"hostname": "DC01.EXAMPLE.TEST", "ip": "192.0.2.1"},
    ]
    assert sessions[-1]["ntds_dumped"] is dump_succeeded
    assert attempted_dcs == (["192.0.2.1"] if dump_succeeded else ["192.0.2.1", "192.0.2.2"])
    if dump_succeeded:
        assert sessions[-1]["ntds_dc"] == "192.0.2.1"


@pytest.mark.parametrize("first_failure", ["missing", "partial"])
def test_ntds_failover_discards_partial_output_and_preserves_success(monkeypatch, tmp_path, first_failure):
    calls = []
    warnings = []
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "print_warning", warnings.append)
    old_dump = tmp_path / "EXAMPLE.TEST.ntds"
    old_dump.write_text("previous")

    def run(command, **kwargs):
        calls.append(command[1].rsplit("@", 1)[-1])
        dump = kwargs["cwd"] / "EXAMPLE.TEST.ntds"
        if len(calls) == 1:
            if first_failure == "partial":
                dump.write_text(NTDS_RECORD)
            return subprocess.CompletedProcess(
                command, 0,
                stdout="[-] Error while processing user!\n" if first_failure == "partial" else "",
                stderr="",
            )
        dump.write_text(NTDS_RECORD)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    result = enum._dump_ntds(
        "EXAMPLE.TEST", "admin", "secret", ["192.0.2.1", "192.0.2.1", "192.0.2.2"], tmp_path,
    )
    assert result == (old_dump, "192.0.2.2")
    assert calls == ["192.0.2.1", "192.0.2.2"]
    assert old_dump.read_text() == NTDS_RECORD
    assert any(
        "processing user" in warning if first_failure == "partial"
        else "No valid NTDS" in warning
        for warning in warnings
    )
    assert set(tmp_path.iterdir()) == {old_dump, tmp_path / "evidence"}
    transcripts = sorted((tmp_path / "evidence").glob("enum-ntds-*.txt"))
    assert len(transcripts) == 2
    for transcript in transcripts:
        contents = transcript.read_text()
        assert "secretsdump.py" in contents and "Return code: 0" in contents
        assert "secret" not in contents.replace("secretsdump.py", "")


@pytest.mark.parametrize(
    "failure", ["missing", "empty", "invalid", "encoding", "resume", "nonzero", "warning"],
)
def test_ntds_rejects_failed_or_incomplete_attempts(monkeypatch, tmp_path, failure):
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    warnings = []
    monkeypatch.setattr(enum, "print_warning", warnings.append)
    old_dump = tmp_path / "EXAMPLE.TEST.ntds"
    old_dump.write_text("previous")

    def run(command, **kwargs):
        directory = kwargs["cwd"]
        if failure != "missing":
            content = "" if failure == "empty" else "not a hash\n" if failure == "invalid" else NTDS_RECORD
            (directory / "EXAMPLE.TEST.ntds").write_text(content)
        if failure == "encoding":
            (directory / "EXAMPLE.TEST.ntds").write_bytes(b"\xff")
        if failure == "resume":
            (directory / "sessionresume_test").write_text("partial")
        return subprocess.CompletedProcess(
            command, 1 if failure == "nonzero" else 0,
            stdout="[!] DRSCrackNames returned 0 items, skipping\n" if failure == "warning" else "",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", run)
    assert enum._dump_ntds("EXAMPLE.TEST", "admin", "secret", ["192.0.2.1"], tmp_path) is None
    assert old_dump.read_text() == "previous"
    assert warnings
    assert set(tmp_path.iterdir()) == {old_dump, tmp_path / "evidence"}
    assert (tmp_path / "evidence" / "enum-ntds-192.0.2.1.txt").is_file()


def test_ntds_authentication_failure_stops_retry_and_redacts_secrets(monkeypatch, tmp_path):
    calls, warnings, errors = [], [], []
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "print_warning", warnings.append)
    monkeypatch.setattr(enum, "print_error", errors.append)

    def run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 0, stdout="[-] STATUS_LOGON_FAILURE secret 0123456789abcdef0123456789abcdef\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", run)
    assert enum._dump_ntds(
        "EXAMPLE.TEST", "admin", "secret", ["192.0.2.1", "192.0.2.2"], tmp_path,
    ) is None
    assert len(calls) == 1
    assert "secret" not in " ".join(warnings)
    assert "0123456789abcdef0123456789abcdef" not in " ".join(warnings)
    assert any("not trying additional DCs" in error for error in errors)


def test_ntds_reports_debug_only_early_failure_and_retries_other_dc(monkeypatch, tmp_path):
    calls, warnings = [], []
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "print_warning", warnings.append)

    def run(command, **kwargs):
        calls.append(command[1].rsplit("@", 1)[-1])
        assert "-debug" in command
        if len(calls) == 1:
            return subprocess.CompletedProcess(
                command, 0,
                stdout=(
                    "[+] Impacket Library Installation Path: /sensitive/path\n"
                    "[+] Exiting NTDSHashes.dump() because SMB SessionError: "
                    "STATUS_ACCESS_DENIED secret 0123456789abcdef0123456789abcdef\n"
                    "[*] Cleaning up...\n"
                ),
                stderr="",
            )
        (kwargs["cwd"] / "EXAMPLE.TEST.ntds").write_text(NTDS_RECORD)
        return subprocess.CompletedProcess(
            command, 0, stdout="[+] Routine debug details\n" + NTDS_RECORD, stderr="",
        )

    monkeypatch.setattr(subprocess, "run", run)
    result = enum._dump_ntds(
        "EXAMPLE.TEST", "admin", "secret", ["192.0.2.1", "192.0.2.2"], tmp_path,
    )
    assert result == (tmp_path / "EXAMPLE.TEST.ntds", "192.0.2.2")
    assert calls == ["192.0.2.1", "192.0.2.2"]
    assert any("Preliminary NTDS check failed: SMB SessionError: STATUS_ACCESS_DENIED" in warning
               for warning in warnings)
    assert "secret" not in " ".join(warnings)
    assert "0123456789abcdef0123456789abcdef" not in " ".join(warnings)
    assert "/sensitive/path" not in " ".join(warnings)
    assert "No valid NTDS" not in " ".join(warnings)


def test_ntds_debug_authentication_failure_stops_retry(monkeypatch, tmp_path):
    calls, warnings, errors = [], [], []
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "print_warning", warnings.append)
    monkeypatch.setattr(enum, "print_error", errors.append)

    def run(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command, 0,
            stdout="[+] Exiting NTDSHashes.dump() because STATUS_ACCOUNT_LOCKED_OUT\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", run)
    assert enum._dump_ntds(
        "EXAMPLE.TEST", "admin", "secret", ["192.0.2.1", "192.0.2.2"], tmp_path,
    ) is None
    assert len(calls) == 1
    assert any("STATUS_ACCOUNT_LOCKED_OUT" in warning for warning in warnings)
    assert any("not trying additional DCs" in error for error in errors)


def test_missing_secretsdump_is_reported_without_retry(monkeypatch, tmp_path):
    calls, errors = [], []
    monkeypatch.setattr(enum, "progress", lambda _message: nullcontext())
    monkeypatch.setattr(enum, "print_error", errors.append)

    def run(*_args, **_kwargs):
        calls.append(True)
        raise FileNotFoundError("secretsdump.py not found")

    monkeypatch.setattr(subprocess, "run", run)
    assert enum._dump_ntds(
        "EXAMPLE.TEST", "admin", "secret", ["192.0.2.1", "192.0.2.2"], tmp_path,
    ) is None
    assert len(calls) == 1
    assert "secretsdump.py not found" in errors[0]


def test_scp_retrieval_handles_no_usable_interface(monkeypatch, tmp_path):
    warnings = []
    monkeypatch.setattr(util, "print_section", lambda *_args: None)
    monkeypatch.setattr(util, "print_warning", warnings.append)
    monkeypatch.setattr(
        util.subprocess, "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, stdout=json.dumps([
            {"ifname": "lo", "flags": ["UP"], "addr_info": [
                {"family": "inet", "local": "127.0.0.1"},
            ]},
        ])),
    )
    util.generate_scp_command([tmp_path / "current.zip"])
    assert warnings == ["No usable network interface addresses were found."]
