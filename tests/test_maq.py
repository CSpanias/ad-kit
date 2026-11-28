from types import SimpleNamespace

import pytest
from impacket.ldap.ldapasn1 import SearchResultEntry

from ad_kit.checks import maq
from ad_kit.core.exceptions import CheckExecutionError


def _entry(dn, attrs):
    row = SearchResultEntry()
    row["objectName"] = dn
    for index, (name, value) in enumerate(attrs.items()):
        attribute = row["attributes"].getComponentType().clone()
        attribute["type"] = name
        attribute["vals"].setComponentByPosition(0, value.encode())
        row["attributes"].setComponentByPosition(index, attribute)
    return row


def test_maq_reads_quota_and_linked_sysvol_policy(monkeypatch, tmp_path):
    guid = "11111111-2222-3333-4444-555555555555"
    base = "DC=example,DC=test"
    rows = [
        _entry(base, {"ms-DS-MachineAccountQuota": "10"}),
        _entry(f"OU=Domain Controllers,{base}", {
            "gPLink": f"[LDAP://CN={{{guid}}},CN=Policies,CN=System,{base};0]",
        }),
    ]
    monkeypatch.setattr(maq, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    monkeypatch.setattr(maq, "get_evidence_dir", lambda: tmp_path)

    class SMB:
        closed = False

        def login(self, user, password, domain):
            assert (user, password, domain) == ("user", "secret", "example.test")

        def getFile(self, share, path, write):
            assert share == "SYSVOL" and guid.upper() in path
            text = "[Privilege Rights]\r\nSeMachineAccountPrivilege = *S-1-5-11\r\n"
            write(text.encode("utf-16le"))

        def close(self):
            self.closed = True

    connection = SMB()
    monkeypatch.setattr(maq, "SMBConnection", lambda *_args: connection)
    assert maq._read_maq("dc", "example.test", "user", "secret") == (
        "10", "Authenticated Users",
    )
    assert connection.closed
    assert "secret" not in (tmp_path / "maq-policy.txt").read_text(encoding="utf-8")


def test_maq_missing_scope_is_incomplete_not_a_negative(monkeypatch):
    rows = [_entry("DC=example,DC=test", {"ms-DS-MachineAccountQuota": "0"})]
    monkeypatch.setattr(maq, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    incomplete = []
    monkeypatch.setattr(maq, "record_incomplete", lambda *args: incomplete.append(args))
    assert maq._read_maq("dc", "example.test", "user", "secret") == ("0", "Unknown")
    assert incomplete


def test_maq_closes_smb_and_reports_unreadable_policy(monkeypatch, tmp_path):
    guid = "11111111-2222-3333-4444-555555555555"
    base = "DC=example,DC=test"
    rows = [
        _entry(base, {"ms-DS-MachineAccountQuota": "0"}),
        _entry(f"OU=Domain Controllers,{base}", {
            "gPLink": f"[LDAP://CN={{{guid}}},CN=Policies,CN=System,{base};0]",
        }),
    ]
    monkeypatch.setattr(maq, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    monkeypatch.setattr(maq, "get_evidence_dir", lambda: tmp_path)
    incomplete = []
    monkeypatch.setattr(maq, "record_incomplete", lambda *args: incomplete.append(args))

    class SMB:
        closed = False

        def login(self, *_args):
            raise OSError("SMB unavailable")

        def close(self):
            self.closed = True

    connection = SMB()
    monkeypatch.setattr(maq, "SMBConnection", lambda *_args: connection)
    assert maq._read_maq("dc", "example.test", "user", "secret") == ("0", "Unknown")
    assert connection.closed
    assert any("SMB unavailable" in item[2] for item in incomplete)


def test_maq_ignores_disabled_and_blocked_inherited_links(monkeypatch, tmp_path):
    base = "DC=example,DC=test"
    disabled = "11111111-2222-3333-4444-555555555555"
    blocked = "22222222-2222-3333-4444-555555555555"
    enforced = "33333333-2222-3333-4444-555555555555"

    def link(guid, flags):
        return f"[LDAP://CN={{{guid}}},CN=Policies,CN=System,{base};{flags}]"

    rows = [
        _entry(base, {
            "ms-DS-MachineAccountQuota": "0",
            "gPLink": link(blocked, 0) + link(enforced, 2),
        }),
        _entry(f"OU=Domain Controllers,{base}", {
            "gPLink": link(disabled, 1),
            "gPOptions": "1",
        }),
    ]
    monkeypatch.setattr(maq, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    monkeypatch.setattr(maq, "get_evidence_dir", lambda: tmp_path)
    paths = []

    class SMB:
        def login(self, *_args):
            pass

        def getFile(self, _share, path, write):
            paths.append(path)
            write("[Privilege Rights]\nSeMachineAccountPrivilege = *S-1-5-11\n".encode("utf-16le"))

        def close(self):
            pass

    monkeypatch.setattr(maq, "SMBConnection", lambda *_args: SMB())
    assert maq._read_maq("dc", "example.test", "user", "secret") == (
        "0", "Authenticated Users",
    )
    assert len(paths) == 1 and enforced in paths[0]


def test_maq_rejects_unreadable_quota(monkeypatch):
    rows = [_entry("DC=example,DC=test", {"ms-DS-MachineAccountQuota": "invalid"})]
    monkeypatch.setattr(maq, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    with pytest.raises(CheckExecutionError):
        maq._read_maq("dc", "example.test", "user", "secret")


def _seed_secrets(monkeypatch):
    monkeypatch.setattr(
        maq,
        "secrets",
        SimpleNamespace(token_hex=lambda length: "A" * length),
    )
    monkeypatch.setattr(maq, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(maq, "_read_maq", lambda *_args: ("10", "Authenticated Users"))


def test_maq_check_creates_and_deletes_machine_over_ldap(monkeypatch):
    outputs = {
        "maq": (
            "LDAP 10.0.0.27 389 ADTDC1 [*] Getting the MachineAccountQuota\n"
            "MAQ 10.0.0.27 389 ADTDC1 MachineAccountQuota: 10\n"
            'MAQ 10.0.0.27 389 ADTDC1 - "Authenticated Users" (S-1-5-11)\n'
        ),
        "maq-create-machine": (
            'ADD-COMP 10.0.0.27 389 ADTDC1 Successfully added "ADKIT-AAAA$" '
            'with password "AAAAAAAA"\n'
        ),
        "maq-auth-machine": (
            "SMB 10.0.0.27 445 ADTDC1 [+] assureddt.uk\\ADKIT-AAAA$:********\n"
        ),
        "maq-delete-machine": (
            'ADD-COMP 10.0.0.27 389 ADTDC1 Insufficient rights to delete '
            '"ADKIT-AAAA$"\n'
        ),
    }
    commands = []

    def fake_run_check(name, command, sensitive_values=None):
        commands.append((name, command))
        return outputs[name]

    monkeypatch.setattr(maq, "run_check", fake_run_check)
    _seed_secrets(monkeypatch)

    results = maq.maq_check(
        "10.0.0.27",
        "csacyber26",
        "pass",
    )

    assert results["machine_account_quota"] == "10"
    assert results["machine_join_group"] == "Authenticated Users"
    assert results["machine_created"] is True
    assert results["machine_authenticated"] is True
    assert results["machine_deleted"] is False
    assert results["cleanup_method"] == "Domain Admin Required"

    assert commands == [
        (
            "maq-create-machine",
            [
                "nxc", "ldap", "10.0.0.27",
                "-u", "csacyber26",
                "-p", "pass",
                "-M", "add-computer",
                "-o",
                "NAME=ADKIT-AAAA",
                "PASSWORD=AAAAAAAA",
            ],
        ),
        (
            "maq-auth-machine",
            [
                "nxc", "smb", "10.0.0.27",
                "-u", "ADKIT-AAAA$",
                "-p", "AAAAAAAA",
            ],
        ),
        (
            "maq-delete-machine",
            [
                "nxc", "ldap", "10.0.0.27",
                "-u", "csacyber26",
                "-p", "pass",
                "-M", "add-computer",
                "-o",
                "NAME=ADKIT-AAAA",
                "PASSWORD=AAAAAAAA",
                "DELETE=True",
            ],
        ),
    ]


def test_maq_check_reports_denied_when_creation_fails(monkeypatch):
    outputs = {
        "maq": (
            "LDAP 10.0.0.27 389 ADTDC1 [*] Getting the MachineAccountQuota\n"
            "MAQ 10.0.0.27 389 ADTDC1 MachineAccountQuota: 10\n"
        ),
        "maq-create-machine": (
            "ADD-COMP 10.0.0.27 389 ADTDC1 Unable to add the computer\n"
        ),
    }
    commands = []

    def fake_run_check(name, command, sensitive_values=None):
        commands.append((name, command))
        return outputs[name]

    monkeypatch.setattr(maq, "run_check", fake_run_check)
    _seed_secrets(monkeypatch)

    results = maq.maq_check(
        "10.0.0.27",
        "csacyber26",
        "pass",
    )

    assert results["machine_created"] is False
    assert results["machine_authenticated"] is False
    assert results["machine_deleted"] is False
    assert results["cleanup_method"] == "None"

    assert [name for name, _ in commands] == [
        "maq-create-machine",
    ]


def test_maq_check_cleanup_as_standard_user(monkeypatch):
    outputs = {
        "maq": "MAQ 10.0.0.27 389 ADTDC1 MachineAccountQuota: 10\n",
        "maq-create-machine": "Successfully added the machine account\n",
        "maq-auth-machine": "SMB 10.0.0.27 445 ADTDC1 [+] authenticated\n",
        "maq-delete-machine": (
            'Successfully deleted the "ADKIT-AAAA$" Computer account\n'
        ),
    }

    def fake_run_check(name, command, sensitive_values=None):
        return outputs[name]

    monkeypatch.setattr(maq, "run_check", fake_run_check)
    _seed_secrets(monkeypatch)

    results = maq.maq_check(
        "10.0.0.27",
        "csacyber26",
        "pass",
    )

    assert results["machine_created"] is True
    assert results["machine_deleted"] is True
    assert results["cleanup_method"] == "Standard User"