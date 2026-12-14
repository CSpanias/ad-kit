import errno
import io
import re
import threading
from contextlib import nullcontext

import pytest
from rich.console import Console

from ad_kit.checks import smb
from ad_kit.commands.checks import unauthenticated
from ad_kit.core import console as console_helpers
from ad_kit.core import util
from ad_kit.core.checks import append_captured_evidence
from ad_kit.reporting import html, markdown, results
from ad_kit.reporting import json as json_report


@pytest.mark.parametrize(("flags", "guest", "expected_null", "expected_guest"), [
    (smb.smb3structs.SMB2_SESSION_FLAG_IS_NULL, False, True, False),
    (0, True, None, True),
    (0, False, None, False),
])
def test_smb_empty_credentials_use_actual_session_flags(
    monkeypatch, tmp_path, flags, guest, expected_null, expected_guest
):
    class Server:
        _Connection = {"ServerSecurityMode": 1}
        _Session = {"SessionFlags": flags}

    class Connection:
        closed = False

        def getDialect(self):
            return smb.smb3structs.SMB2_DIALECT_311

        def getSMBServer(self):
            return Server()

        def isSigningRequired(self):
            return True

        def isGuestSession(self):
            return guest

        def login(self, username, password):
            assert username == password == ""

        def close(self):
            self.closed = True

    connection = Connection()

    def connect(*_args, **kwargs):
        if "preferredDialect" in kwargs:
            raise OSError("connection reset")
        return connection

    seen = []
    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", connect)
    monkeypatch.setattr(smb, "_share_names", lambda _conn: (
        [("public\n\x1b", 0)], "partial share listing", False
    ))
    monkeypatch.setattr(smb, "_user_names", lambda _conn: (
        seen.append("users") or ["alice", "élise\n\x1b\\"], None, False
    ))
    result = smb.smb_configuration_check(
        "dc", "192.0.2.1", enumerate_users=True, domain="example.test"
    )
    assert result["signing"] == "[red]✗ Disabled[/red]"
    assert result["smbv1"] == "[yellow]⚠ Unknown[/yellow]"
    assert (result["null_auth"], result["guest_auth"]) == (expected_null, expected_guest)
    assert connection.closed
    assert result["anonymous_shares"] == 1
    assert not result["anonymous_shares_complete"]
    assert result["anonymous_users"] == 2 and result["anonymous_users_complete"]
    assert result["anonymous_incomplete"] == ["partial share listing"]
    assert seen == ["users"]
    evidence = (tmp_path / "smb-anonymous-enumeration-dc.txt").read_text(encoding="utf-8")
    assert "public" in evidence and "alice" in evidence and "partial" in evidence
    assert "\n  public\\n\\x1b\n" in evidence
    assert "\n  élise\\n\\x1b\\\\\n" in evidence
    identity = "Guest" if guest else "null" if expected_null else "identity unverified"
    assert f"Session: SMB login with empty username and password ({identity})" in evidence
    assert "\n\nMethod: SRVS" in evidence and "\n\nMethod: SAMR" in evidence


@pytest.mark.parametrize(("error", "expected", "evidence_label"), [
    (
        smb.NetBIOSError(
            "Error occurs while reading from remote", smb.ERRCLASS_OS, errno.ECONNRESET
        ),
        "[green]✓ Disabled[/green]",
        "SMBv1 negotiation reset:",
    ),
    (
        ConnectionResetError(errno.ECONNRESET, "connection reset"),
        "[green]✓ Disabled[/green]",
        "SMBv1 negotiation reset:",
    ),
    (
        smb.SessionError(smb.nt_errors.STATUS_NOT_SUPPORTED),
        "[green]✓ Disabled[/green]",
        "SMBv1 negotiation rejected:",
    ),
    (smb.NetBIOSTimeout(), "[yellow]⚠ Unknown[/yellow]", "SMBv1 negotiation inconclusive:"),
    (
        smb.NetBIOSError("other NetBIOS error", 0, errno.ECONNRESET),
        "[yellow]⚠ Unknown[/yellow]",
        "SMBv1 negotiation inconclusive:",
    ),
    (
        ConnectionRefusedError(errno.ECONNREFUSED, "connection refused"),
        "[yellow]⚠ Unknown[/yellow]",
        "SMBv1 negotiation inconclusive:",
    ),
    (
        TimeoutError(errno.ETIMEDOUT, "timed out"),
        "[yellow]⚠ Unknown[/yellow]",
        "SMBv1 negotiation inconclusive:",
    ),
])
def test_smbv1_reset_is_distinct_from_other_probe_failures(
    monkeypatch, tmp_path, error, expected, evidence_label
):
    class Connection:
        def getDialect(self):
            return smb.smb3structs.SMB2_DIALECT_21

        def isSigningRequired(self):
            return True

        def login(self, *_args):
            raise smb.SessionError(smb.nt_errors.STATUS_LOGON_FAILURE)

        def close(self):
            pass

    def connect(*_args, **kwargs):
        if "preferredDialect" in kwargs:
            raise error
        return Connection()

    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", connect)
    result = smb.smb_configuration_check("dc", "192.0.2.1")

    assert result["smbv1"] == expected
    assert result["signing"] == "[green]✓ Enabled[/green]"
    evidence = (tmp_path / "smb-dc.txt").read_text(encoding="utf-8")
    assert evidence_label in evidence
    assert str(error) in evidence


def test_smbv1_recognizes_linux_netbios_reset(monkeypatch):
    monkeypatch.setattr(smb.errno, "ECONNRESET", 104)
    error = smb.NetBIOSError("Error occurs while reading from remote", smb.ERRCLASS_OS, 104)
    assert smb._connection_reset(error)


def test_smb_users_are_paged_and_partial_results_are_preserved(monkeypatch):
    class RPC:
        def disconnect(self):
            pass

    monkeypatch.setattr(smb, "_rpc", lambda *_args: RPC())
    monkeypatch.setattr(smb.samr, "hSamrConnect2", lambda _rpc: {"ServerHandle": "server"})
    monkeypatch.setattr(smb.samr, "hSamrEnumerateDomainsInSamServer", lambda *_args, **_kw: {
        "ErrorCode": 0, "Buffer": {"Buffer": [{"Name": "BUILTIN"}, {"Name": "EXAMPLE"}]}
    })
    monkeypatch.setattr(
        smb.samr, "hSamrLookupDomainInSamServer", lambda *_args: {"DomainId": "sid"}
    )
    monkeypatch.setattr(
        smb.samr, "hSamrOpenDomain", lambda *_args, **_kw: {"DomainHandle": "domain"}
    )
    page = {
        "ErrorCode": smb.nt_errors.STATUS_MORE_ENTRIES, "EnumerationContext": 1,
        "Buffer": {"Buffer": [{"Name": "alice"}]},
    }

    def enumerate_users(_rpc, _domain, *, enumerationContext):
        if enumerationContext == 0:
            raise smb.DCERPCException(error_code=smb.nt_errors.STATUS_MORE_ENTRIES, packet=page)
        raise OSError("connection lost")

    monkeypatch.setattr(smb.samr, "hSamrEnumerateUsersInDomain", enumerate_users)
    users, error, denied = smb._user_names(object())
    assert users == ["alice"] and "connection lost" in error and not denied


@pytest.mark.parametrize(("code", "expected"), [
    (smb.nt_errors.STATUS_LOGON_FAILURE, False),
    (smb.nt_errors.STATUS_ACCESS_DENIED, False),
    (smb.nt_errors.STATUS_NOT_SUPPORTED, None),
])
def test_smb_login_failure_preserves_configuration(monkeypatch, tmp_path, code, expected):
    class Connection:
        def getDialect(self):
            return smb.smb.SMB_DIALECT

        def isSigningRequired(self):
            return True

        def login(self, *_args):
            raise smb.SessionError(code)

        def close(self):
            pass

    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", lambda *_args, **_kw: Connection())
    result = smb.smb_configuration_check("host", "192.0.2.1")
    assert result["signing"] == "[green]✓ Enabled[/green]"
    assert result["smbv1"] == "[red]✗ Enabled[/red]"
    assert result["null_auth"] is expected
    assert result["anonymous_shares"] is None


def test_smb_host_does_not_enumerate_users(monkeypatch, tmp_path):
    class Server:
        _Session = {"SessionFlags": smb.smb3structs.SMB2_SESSION_FLAG_IS_NULL}

    class Connection:
        def getDialect(self):
            return smb.smb3structs.SMB2_DIALECT_21

        def getSMBServer(self):
            return Server()

        def isSigningRequired(self):
            return True

        def login(self, *_args):
            pass

        def isGuestSession(self):
            return False

        def close(self):
            pass

    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", lambda *_args, **_kw: Connection())
    monkeypatch.setattr(smb, "_share_names", lambda _conn: ([], None, True))
    monkeypatch.setattr(
        smb, "_user_names", lambda _conn: pytest.fail("Users should only be queried on DCs")
    )
    result = smb.smb_configuration_check("host", "192.0.2.1")
    assert result["anonymous_shares"] == 0 and result["anonymous_incomplete"] == []
    assert "share enumeration denied" in (
        tmp_path / "smb-anonymous-enumeration-host.txt"
    ).read_text()


def test_smb_resolves_short_names_against_selected_dc(monkeypatch):
    queries = []

    class Resolver:
        def __init__(self, *, configure):
            assert not configure

        def resolve(self, name, kind, *, search):
            assert self.nameservers == ["192.0.2.1"] and not search
            queries.append((name, kind))
            if kind == "A":
                raise smb.dns.resolver.NoAnswer()
            return [type("Answer", (), {"address": "2001:db8::1"})()]

    monkeypatch.setattr(smb.dns.resolver, "Resolver", Resolver)
    assert smb._resolve_host("srv01", "192.0.2.1", "example.test") == "2001:db8::1"
    assert queries == [("srv01.example.test", "A"), ("srv01.example.test", "AAAA")]


def test_host_dns_filter_only_excludes_confirmed_missing_records(monkeypatch):
    class Resolver:
        def __init__(self, *, configure):
            assert not configure

        def resolve(self, name, kind, *, search):
            assert self.nameservers == ["192.0.2.1"]
            if name.startswith("missing."):
                raise smb.dns.resolver.NXDOMAIN()
            if name.startswith("empty."):
                raise smb.dns.resolver.NoAnswer()
            if name.startswith("timeout."):
                raise smb.dns.exception.Timeout()
            return [type("Answer", (), {"address": "192.0.2.10"})()]

    monkeypatch.setattr(smb.dns.resolver, "Resolver", Resolver)
    included, missing, errors = smb.filter_hosts_without_dns(
        ["present", "PRESENT.", "missing", "empty", "timeout", "192.0.2.22"],
        "192.0.2.1", "example.test",
    )
    assert included == ["present", "timeout", "192.0.2.22"]
    assert missing == ["missing", "empty"]
    assert [host for host, _ in errors] == ["timeout"]


@pytest.mark.parametrize("legacy_login_succeeds", [True, False])
def test_smb_unverified_session_uses_legacy_when_available(
    monkeypatch, tmp_path, legacy_login_succeeds
):
    class Server:
        _Session = {"SessionFlags": 0}
        _Connection = {"ServerSecurityMode": 1}

    class Connection:
        def __init__(self, legacy):
            self.legacy = legacy
            self.closed = False

        def getDialect(self):
            return smb.smb.SMB_DIALECT if self.legacy else smb.smb3structs.SMB2_DIALECT_311

        def getSMBServer(self):
            return Server()

        def isGuestSession(self):
            return False

        def isSigningRequired(self):
            return False

        def login(self, *_args):
            if self.legacy and not legacy_login_succeeds:
                raise OSError("legacy login failed")

        def close(self):
            self.closed = True

    modern, legacy = Connection(False), Connection(True)
    seen = []
    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(
        smb, "SMBConnection",
        lambda *_args, **kwargs: legacy if "preferredDialect" in kwargs else modern,
    )
    monkeypatch.setattr(
        smb, "_share_names",
        lambda connection: (seen.append(connection) or [("public", 0)], None, False),
    )
    result = smb.smb_configuration_check("host", "192.0.2.1")
    assert seen == [legacy if legacy_login_succeeds else modern]
    assert result["null_auth"] is (True if legacy_login_succeeds else None)
    assert result["anonymous_shares"] == 1
    assert modern.closed and legacy.closed
    evidence = (tmp_path / "smb-anonymous-enumeration-host.txt").read_text()
    assert ("(null)" if legacy_login_succeeds else "(identity unverified)") in evidence


def test_smb_anonymous_evidence_limits_lists_without_invented_commands(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    users = "".join(f"  user{i:02}\n" for i in range(12))
    record = unauthenticated.CheckEvidence(
        "smb-anonymous-enumeration-DC", [],
        "Target: DC\nMethod: SRVS RPC\nShares:\n  public\n"
        "Method: SAMR RPC\nUsers:\n" + users + "Error: partial enumeration", "",
    )
    assert unauthenticated._show_anonymous_evidence(
        [record], [{"host": "DC", "null_auth": True}], "smb"
    )
    text = output.getvalue()
    assert "[SMB Share and User Enumeration - Empty Credentials]" not in text
    assert "Share names and user accounts returned with empty credentials" not in text
    assert "\nTarget: DC" in text
    assert "public" in text and "user09" in text and "user10" not in text
    assert "2 additional row(s) omitted" in text
    assert "partial enumeration" in text and "$ nxc" not in text


@pytest.mark.parametrize(("shares", "users"), [
    ("  public\n", ""),
    ("", "  alice\n"),
    ("  public\n", "  alice\n"),
])
def test_smb_evidence_preserves_observed_names_without_label(monkeypatch, shares, users):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    record = unauthenticated.CheckEvidence(
        "smb-anonymous-enumeration-DC", [],
        "Target: DC\nSession: SMB login with empty username and password (identity unverified)\n"
        f"Shares:\n{shares}Users:\n{users}", "",
    )
    assert unauthenticated._show_anonymous_evidence(
        [record], [{"host": "DC", "null_auth": None, "empty_auth": True}], "smb"
    )
    text = output.getvalue()
    assert "Enumeration - Empty Credentials]" not in text
    assert "returned with empty credentials" not in text
    assert ("public" in text) is bool(shares)
    assert ("alice" in text) is bool(users)
    assert "identity unverified" in text


def test_ldap_evidence_has_no_finding_label(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(
        unauthenticated, "console",
        Console(file=output, width=200, force_terminal=True, color_system="truecolor"),
    )
    record = unauthenticated.CheckEvidence(
        "ldap-anonymous-users-DC", [], "Target: DC\nUsers:\n  alice", "",
    )
    assert unauthenticated._show_anonymous_evidence(
        [record], [{"dc_hostname": "DC", "anonymous_bind": "[red]✗ Permitted[/red]"}], "ldap"
    )
    text = output.getvalue()
    assert not any(char in text for char in "┌┐└┘│─")
    assert "\x1b[48;2;255;255;204m" not in text
    assert "User entries returned with empty credentials" not in text
    assert "Target: DC" in text and "alice" in text


@pytest.mark.parametrize("protocol", ["ldap", "smb"])
@pytest.mark.parametrize("width", [120, 50])
def test_enumeration_evidence_has_no_finding_label(monkeypatch, protocol, width):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=width))
    if protocol == "ldap":
        record = unauthenticated.CheckEvidence(
            "ldap-anonymous-users-DC", [], "Target: DC\nUsers:\n  alice", "",
        )
        result = {"dc_hostname": "DC", "anonymous_bind": "[red]✗ Permitted[/red]"}
        banner = "User entries returned with empty credentials"
    else:
        record = unauthenticated.CheckEvidence(
            "smb-anonymous-enumeration-DC", [], "Target: DC\nUsers:\n  alice", "",
        )
        result = {"host": "DC", "null_auth": True}
        banner = "User accounts returned with empty credentials"

    assert unauthenticated._show_anonymous_evidence([record], [result], protocol)
    lines = output.getvalue().splitlines()
    assert banner not in output.getvalue()
    assert any("Target: DC" in line for line in lines)
    assert any("alice" in line for line in lines)
    assert all(len(line) <= width for line in lines)


@pytest.mark.parametrize(("signing", "binding", "anonymous"), [
    ("[green]✓ Required[/green]", "[green]✓ Enforced[/green]", "[green]✓ Disabled[/green]"),
    ("[yellow]⚠ Unknown[/yellow]", "[yellow]⚠ Unknown[/yellow]",
     "[yellow]⚠ Unknown[/yellow]"),
    ("[red]✗ Not Required[/red]", "[green]✓ Enforced[/green]", "[green]✓ Disabled[/green]"),
    ("[red]✗ Not Required[/red]", "[red]✗ Not Enforced[/red]", "[red]✗ Permitted[/red]"),
])
def test_ldap_table_has_results_without_finding_label(monkeypatch, signing, binding, anonymous):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda _findings: None)
    monkeypatch.setattr(unauthenticated, "ldap_check", lambda: ([{
        "dc_hostname": "DC", "signing": signing, "channel_binding": binding,
        "anonymous_bind": anonymous, "anonymous_users": 1,
    }], []))

    unauthenticated.run_ldap_checks()
    text = output.getvalue()
    assert "Insecure LDAP configuration" not in text
    assert "DC" in text and "LDAP Signing" in text and "Channel Binding" in text


@pytest.mark.parametrize("has_finding", [False, True])
def test_asrep_results_have_no_finding_label(monkeypatch, has_finding):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=120))
    monkeypatch.setattr(unauthenticated, "print_section", lambda _title: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda _findings: None)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_users_exported": True,
    })
    findings = [unauthenticated.Finding("ASREP-001", "AS-REP", "", "")] if has_finding else []
    monkeypatch.setattr(
        unauthenticated, "asreproast_check",
        lambda *_args: ({"accounts": ["alice"] if has_finding else []}, findings),
    )
    monkeypatch.setattr(unauthenticated, "asreproast_privileged_check", lambda *_args: ({}, []))

    unauthenticated.run_asreproast_checks("secret")

    text = output.getvalue()
    assert "Accounts susceptible to AS-REP roasting" not in text
    assert ("alice" in text) is has_finding


def test_smb_orchestration_scopes_users_and_runs_hosts_in_parallel(monkeypatch, tmp_path):
    results.reset()
    output = io.StringIO()
    barrier = threading.Barrier(2)
    calls = []
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
        "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["DC", "HOST1", "HOST2"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", lambda *_args: ([], []))

    def configuration(host, dc, *, enumerate_users, domain):
        calls.append((host, dc, enumerate_users, domain))
        if host != "DC":
            barrier.wait(timeout=5)
        else:
            append_captured_evidence([unauthenticated.CheckEvidence(
                "smb-anonymous-enumeration-DC", [],
                "Target: DC\nShares:\n  public\nUsers:\n  alice", "",
            )])
        return {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": True,
            "guest_auth": False, "anonymous_shares": 1 if host == "DC" else 0,
            "anonymous_users": 1 if host == "DC" else None,
            "anonymous_users_complete": host == "DC", "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    with util.check_workers(2):
        unauthenticated.run_smb_checks("secret")
    assert sorted(calls) == [
        ("DC", "192.0.2.1", True, "example.test"),
        ("HOST1", "192.0.2.1", False, "example.test"),
        ("HOST2", "192.0.2.1", False, "example.test"),
    ]
    assert "Share names and user accounts returned with empty credentials" not in output.getvalue()
    dc_section = output.getvalue().split("SMB Checks - Domain Controllers", 1)[1].split(
        "SMB Checks - Hosts", 1
    )[0]
    host_section = output.getvalue().split("SMB Checks - Hosts", 1)[1].split(
        "SMB Checks - Share Access", 1
    )[0]
    assert "Insecure SMB configuration" not in dc_section
    assert "Empty-credential enumeration permitted" not in host_section
    assert "Target: DC" in output.getvalue() and "alice" in output.getvalue()
    assert any(finding.id == "SMB-003" for finding in results._findings)
    results.reset()




@pytest.mark.parametrize(("observations", "expected_columns", "statuses"), [
    ([(0, 0, True, False, False)], [], ["Disabled"]),
    ([(0, 0, True, True, False)], [], ["Disabled"]),
    ([(None, None, False, False, False)], [], ["Disabled"]),
    ([(0, 2, True, True, False)], ["Anon Users"], ["Permitted"]),
    ([(3, 0, True, True, False)], ["Anon Shares"], ["Permitted"]),
    ([(3, 2, True, True, False)], ["Anon Shares", "Anon Users"], ["Permitted"]),
    ([(0, 2, True, True, False), (3, 0, True, True, False)],
     ["Anon Shares", "Anon Users"], ["Permitted", "Permitted"]),
    ([(None, None, False, True, False)], [], ["Disabled"]),
    ([(None, None, False, None, False)], [], ["Disabled"]),
    ([(0, None, False, True, False)], [], ["Disabled"]),
    ([(None, 2, False, True, False)], ["Anon Users"], ["Permitted"]),
    ([(2, None, False, None, True)], ["Anon Shares"], ["Permitted"]),
    ([(0, 0, True, None, True)], [], ["Disabled"]),
])
def test_dc_table_only_shows_observed_enumeration_columns(
    monkeypatch, tmp_path, observations, expected_columns, statuses
):
    results.reset()
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    hosts = [f"DC{i}" for i in range(len(observations))]
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: hosts)
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: hosts)
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)

    def configuration(host, _dc, *, enumerate_users, domain=""):
        shares, users, complete, null_auth, guest = observations[int(host[2:])]
        return {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": null_auth,
            "guest_auth": guest, "anonymous_shares": shares, "anonymous_users": users,
            "anonymous_users_complete": complete, "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    unauthenticated.run_smb_checks()
    table = output.getvalue().split("SMB Checks - Domain Controllers", 1)[1].split(
        "SMB Checks - Hosts", 1
    )[0]
    assert "Anonymous Enumeration" in table
    for column in ("Anon Shares", "Anon Users"):
        assert (column in table) == (column in expected_columns)
    for host, status, (shares, users, *_rest) in zip(hosts, statuses, observations):
        row = next(line for line in table.splitlines() if host in line)
        assert status in row
        cells = [cell.strip() for cell in row.split("│")[1:-1]]
        counts = cells[4:]
        expected_counts = [
            count for column, count in (("Anon Shares", shares), ("Anon Users", users))
            if column in expected_columns
        ]
        assert len(counts) == len(expected_counts)
        for cell, count in zip(counts, expected_counts):
            if count is not None:
                assert re.search(rf"\b{count}\b", cell)
    results.reset()


def test_dc_enumeration_is_unknown_when_empty_results_are_incomplete():
    result = {
        "null_auth": True, "guest_auth": False, "anonymous_shares": 0,
        "anonymous_users": 0, "anonymous_users_complete": True,
        "anonymous_incomplete": ["Share enumeration reported an error"],
    }
    assert unauthenticated._anonymous_enumeration_status(result, enumerate_users=True) == "Disabled"






def test_smb_host_summary_counts_verified_and_incomplete_results(monkeypatch, tmp_path):
    results.reset()
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    monkeypatch.setattr(
        unauthenticated, "load_domain_computers",
        lambda: ["A", "B", "C", "D", "E", "F", "G", "H", "a.", "missing"],
    )
    notices = []
    def info(message):
        notices.append(message)
        print(f"[*] {message}", file=output)
    monkeypatch.setattr(unauthenticated, "print_info", info)
    monkeypatch.setattr(
        unauthenticated, "filter_hosts_without_dns",
        lambda hosts, *_args: (
            [host for host in hosts if host != "missing"], ["missing"], [("G", "timeout")]
        ),
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)

    def configuration(host, _dc, *, enumerate_users, domain=""):
        assert not enumerate_users
        if host == "F":
            raise unauthenticated.CheckExecutionError("smb-F", [], stderr="failed")
        return {
            "host": host,
            "signing": (
                "[red]✗ Disabled[/red]" if host == "B"
                else "[yellow]⚠ Unknown[/yellow]" if host == "C"
                else "[green]✓ Enabled[/green]"
            ),
            "smbv1": "[red]✗ Enabled[/red]" if host == "B" else "[green]✓ Disabled[/green]",
            "null_auth": True if host in {"A", "C", "E"} else False if host == "B" else None,
            "guest_auth": host in {"D", "H"},
            "anonymous_shares": {"A": 3, "D": 1, "E": 0}.get(host),
            "anonymous_users": None,
            "anonymous_incomplete": ["enumeration failed"] if host in {"C", "H"} else [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    print("Users:\n  'kiera'", file=output)
    unauthenticated.run_smb_checks()
    assert "  'kiera'\n\n[*] Skipped 1 host without A or AAAA DNS records." in output.getvalue()
    summary = output.getvalue().split("SMB Checks - Hosts", 1)[1].split(
        "SMB Checks - Share Access", 1
    )[0]
    assert "SMB signing not required" not in summary
    for label, enabled, disabled, unknown in [
        ("SMB Signing", 5, 1, 2),
        ("SMBv1", 1, 6, 1),
        ("Anonymous Enumeration", 2, 2, 4),
    ]:
        assert re.search(
            rf"{re.escape(label)}\s+│\s+{enabled}\s+│\s+{disabled}\s+│\s+{unknown}\s+│",
            summary,
        )
    assert any("SMB configuration - F" in entry for entry in results._incomplete)
    assert any("SMB anonymous enumeration - C" in entry for entry in results._incomplete)
    assert any("SMB DNS lookup - G: timeout" in entry for entry in results._incomplete)
    assert any("Skipped 1 host without A or AAAA DNS records" in note for note in notices)
    finding = next(finding for finding in results._findings if finding.id == "SMB-003")
    assert sorted(finding.affected_assets) == ["A", "D"]
    results.reset()


@pytest.mark.parametrize(("unsigned", "controllers", "expected"), [
    ([], ["DC"], None),
    (["HOST"], [], "one system did not require SMB signing:"),
    (["HOST", "SERVER"], [], "two systems did not require SMB signing:"),
    (
        ["HOST", "DC."],
        ["dc"],
        "two systems, including one Domain Controller (DC), did not require SMB signing:",
    ),
    (
        ["DC1", "DC2", "HOST"],
        ["dc1.", "dc2"],
        "three systems, including two Domain Controllers (DCs), did not require SMB signing:",
    ),
    ([f"HOST{i}" for i in range(9)], [], "nine systems did not require SMB signing:"),
    ([f"HOST{i}" for i in range(10)], [], "10 systems did not require SMB signing:"),
])
def test_smb_signing_finding_summarises_affected_systems(
    monkeypatch, tmp_path, unsigned, controllers, expected
):
    results.reset()
    hosts = unsigned + ["UNKNOWN"]
    monkeypatch.setattr(unauthenticated, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: hosts)
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: controllers)
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    def configuration(host, *_args, **_kwargs):
        append_captured_evidence([
            unauthenticated.CheckEvidence(
                f"smb-{host}", [],
                f"Target: {host}\nMethod: Impacket SMB negotiation and empty-credential login\n"
                f"SMB signing required: {'no' if host in unsigned else 'unknown'}", "",
            )
        ])
        return {
            "host": host,
            "signing": (
                "[red]✗ Disabled[/red]" if host in unsigned
                else "[yellow]⚠ Unknown[/yellow]"
            ),
            "smbv1": "[green]✓ Disabled[/green]",
            "null_auth": False, "anonymous_shares": None, "anonymous_users": None,
            "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    unauthenticated.run_smb_checks()
    finding = next((f for f in results._findings if f.id == "SMB-001"), None)
    if expected is None:
        assert finding is None
    else:
        assert finding is not None
        assert finding.commentary.strip().startswith(
            "Server Message Block (SMB) is widely used"
        )
        commentary = markdown.format_paragraphs(finding.commentary)
        assert expected.removesuffix(":") + "." in commentary
        assert "NTLM authentication" in commentary
        description = markdown.format_finding_sections(finding)["Commentary"]
        introduction = "The following summaries show a sample of the captured SMB results:"
        assert f"\n\n{introduction}\n\n```text" in description
        assert f"<p>{introduction}</p>" in html.render_html([finding])
        assert "No NTLM relay attack was attempted." not in description
        assert sorted(finding.affected_assets) == sorted(unsigned)
        assert "Affected Assets" not in markdown.format_findings([finding])
        assert "Affected Assets" not in html.render_html([finding])
        assert finding.evidence_in_commentary
        assert finding.evidence_table is not None
        normalized_controllers = {dc.rstrip(".").casefold() for dc in controllers}
        expected_hosts = sorted(
            unsigned,
            key=lambda host: (host.rstrip(".").casefold() not in normalized_controllers,
                              host.casefold()),
        )
        assert finding.evidence_table.introduction == "The following systems were affected:"
        assert finding.evidence_table.rows == [
            (f"{host} (DC)" if host.rstrip(".").casefold() in normalized_controllers else host,)
            for host in expected_hosts
        ]
        assert finding.additional_evidence_tables == []
        assert [step.title for step in finding.screenshot_steps if step.title] == [
            "SMB signing was not enforced"
            + (" for both domain controllers and hosts" if any(
                host.rstrip(".").casefold() in normalized_controllers for host in unsigned
            ) and any(
                host.rstrip(".").casefold() not in normalized_controllers for host in unsigned
            ) else "")
        ]
        assert len(finding.screenshot_steps) == 1
        assert finding.commentary_excerpts[0].output == finding.screenshot_steps[0].output
        assert finding.title == "SMB Signing Not Enforced"
        assert finding.evidence_table.columns == ("Host",)
        assert finding.screenshot_steps[0].table is None
        assert not finding.technical_details
        assert finding.commentary_note_after_evidence
        assert "NTLM relay attack was attempted." not in markdown.format_paragraphs(
            finding.commentary_note
        )
        assert "one host could not be fully assessed" in finding.commentary_note
        if len(unsigned) > 1:
            assert f"(+{len(unsigned) - 1} more affected hosts)" in (
                finding.screenshot_steps[0].output
            )
        report = html.render_html([finding])
        assert (
            '<mark class="screenshot-proof">SMB signing required: no</mark>'
        ) in report
        assert 'class="screenshot-card screenshot-card--probe"' in report
        assert '<table class="screenshot-table">' not in report
        assert report.index(f"<li>{expected_hosts[-1]}") < report.index("<strong>Note</strong>:")
        assert "<summary>Evidence</summary>" not in report
        commentary = report.index("<summary>Commentary</summary>")
        assert commentary < report.index("<ul>", commentary)
        assert "<th>SMB Signing</th>" not in report
        assert all(host in markdown.format_findings([finding]) for host in unsigned)
    results.reset()


@pytest.mark.parametrize(("enabled", "controllers", "expected"), [
    ([], ["DC"], None),
    (["HOST"], [], "one system had SMBv1 enabled:"),
    (["HOST", "SERVER"], [], "two systems had SMBv1 enabled:"),
    (
        ["HOST", "DC."],
        ["dc"],
        "two systems, including one Domain Controller (DC), had SMBv1 enabled:",
    ),
    (
        ["DC1", "DC2", "HOST"],
        ["dc1.", "dc2"],
        "three systems, including two Domain Controllers (DCs), had SMBv1 enabled:",
    ),
    (
        ["HOST", "DC1", "DC2", "DC3", "DC4"],
        ["DC1", "DC2"],
        "five systems, including two Domain Controllers (DCs), had SMBv1 enabled:",
    ),
])
def test_smbv1_finding_summarises_affected_systems(
    monkeypatch, tmp_path, enabled, controllers, expected
):
    results.reset()
    hosts = enabled + ["UNKNOWN"]
    monkeypatch.setattr(unauthenticated, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: hosts)
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: controllers)
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    def configuration(host, *_args, **_kwargs):
        append_captured_evidence([
            unauthenticated.CheckEvidence(
                f"smb-{host}", [],
                f"Target: {host}\nMethod: Impacket SMB negotiation and empty-credential login\n"
                "SMB signing required: yes\n"
                + ("SMBv1 negotiation: accepted" if host in enabled
                   else "SMBv1 negotiation inconclusive: timeout"),
                "",
            )
        ])
        return {
            "host": host,
            "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[red]✗ Enabled[/red]" if host in enabled else "[yellow]⚠ Unknown[/yellow]",
            "null_auth": False, "anonymous_shares": None, "anonymous_users": None,
            "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    unauthenticated.run_smb_checks()
    finding = next((f for f in results._findings if f.id == "SMB-002"), None)
    if expected is None:
        assert finding is None
    else:
        assert finding is not None
        assert finding.commentary.strip().startswith(
            "Server Message Block (SMB) is widely used"
        )
        commentary = markdown.format_paragraphs(finding.commentary)
        assert expected.removesuffix(":") + "." in commentary
        assert "did not demonstrate that a specific vulnerability was exploitable" in (
            markdown.format_paragraphs(finding.commentary_note)
        )
        assert "exploitation was not attempted." in markdown.format_paragraphs(
            finding.commentary_note
        )
        assert finding.commentary_note_after_evidence
        step = finding.screenshot_steps[0]
        assert step.table is None
        assert "SMBv1 negotiation: accepted" in step.output
        assert "SMB signing required" not in step.output
        assert not finding.technical_details
        assert (
            '<mark class="screenshot-proof">SMBv1 negotiation: accepted</mark>'
        ) in html.render_html([finding])
        assert sorted(finding.affected_assets) == sorted(enabled)
        assert finding.evidence_in_commentary
        assert finding.evidence_table is not None
        normalized_controllers = {dc.rstrip(".").casefold() for dc in controllers}
        expected_hosts = sorted(
            enabled,
            key=lambda host: (host.rstrip(".").casefold() not in normalized_controllers,
                              host.casefold()),
        )
        assert finding.evidence_table.introduction == "The following systems were affected:"
        assert finding.commentary_excerpts[0].output == finding.screenshot_steps[0].output
        assert finding.evidence_table.rows == [
            (f"{host} (DC)" if host.rstrip(".").casefold() in normalized_controllers else host,)
            for host in expected_hosts
        ]
        assert finding.additional_evidence_tables == []
        assert finding.evidence_table.columns == ("Host",)
        assert "Affected Assets" not in markdown.format_findings([finding])
        assert "Affected Assets" not in html.render_html([finding])
    results.reset()




@pytest.mark.parametrize(("shares", "users", "complete", "guest", "expected"), [
    (None, None, False, False, "Unknown"),
    (0, None, False, False, "Unknown"),
    (None, 1, False, False, "Permitted"),
    (None, 0, False, False, "Unknown"),
    (0, 0, True, False, "Disabled"),
    (1, None, False, True, "Permitted"),
    (None, None, False, True, "Unknown"),
])
def test_anonymous_enumeration_distinguishes_complete_partial_and_guest(
    shares, users, complete, guest, expected
):
    result = {
        "anonymous_shares": shares, "anonymous_users": users,
        "anonymous_users_complete": complete, "null_auth": None if guest else True,
        "guest_auth": guest,
        "anonymous_incomplete": [],
    }
    assert unauthenticated._anonymous_enumeration_status(result, enumerate_users=True) == expected


@pytest.mark.parametrize("dc_evidence_shown", [False, True])
def test_smb_password_prompt_is_separated_from_host_summary(
    monkeypatch, tmp_path, dc_evidence_shown
):
    results.reset()
    output = io.StringIO()
    console = Console(file=output, width=160)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["HOST"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    def show_evidence(*_args):
        if not dc_evidence_shown:
            console.print()
        return dc_evidence_shown

    monkeypatch.setattr(unauthenticated, "_show_anonymous_evidence", show_evidence)
    monkeypatch.setattr(unauthenticated, "smb_configuration_check", lambda *_args, **_kwargs: {
        "host": "HOST", "signing": "[green]✓ Enabled[/green]",
        "smbv1": "[green]✓ Disabled[/green]", "null_auth": False,
        "anonymous_shares": None, "anonymous_users": None, "anonymous_incomplete": [],
    })
    monkeypatch.setattr(
        unauthenticated, "authenticate_standard_user",
        lambda **_kwargs: console.print("Enter the Standard User password:") or "secret",
    )
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", lambda *_args: ([], []))
    unauthenticated.run_smb_checks()
    text = output.getvalue()
    assert text.index("SMB Host Details") < text.index("Enter the Standard User password:")
    results.reset()


























@pytest.mark.parametrize(("observations", "expected", "guest_hosts"), [
    ([(2, None, False)], "share names", []),
    ([(None, 3, True)], "user account information", []),
    ([(2, 3, True)], "share names and user account information", []),
    ([(2, None, False), (None, 3, False)], "share names and user account information", []),
    ([(2, None, False), (None, 3, False)], "share names and user account information", ["DC1"]),
    ([(0, 3, False)], "user account information", []),
    ([(2, 0, True)], "share names", []),
    ([(0, 0, True)], None, []),
])
def test_anonymous_finding_commentary_matches_observed_objects(
    monkeypatch, tmp_path, observations, expected, guest_hosts
):
    results.reset()
    monkeypatch.setattr(unauthenticated, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    hosts = [f"DC{i}" for i in range(len(observations))]
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: hosts)
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: hosts)
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)

    def configuration(host, _dc, *, enumerate_users, domain=""):
        shares, users, complete = observations[int(host[2:])]
        return {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": host not in guest_hosts,
            "guest_auth": host in guest_hosts,
            "anonymous_shares": shares, "anonymous_users": users,
            "anonymous_users_complete": complete, "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    unauthenticated.run_smb_checks()
    finding = next((finding for finding in results._findings if finding.id == "SMB-003"), None)
    if expected is None:
        assert finding is None
        results.reset()
        return
    assert finding is not None
    assert finding.commentary.strip().startswith(
        "Server Message Block (SMB) is widely used"
    )
    assert "naming conventions and potential targets for password guessing" in finding.commentary
    assert "share names may indicate the purpose or location of network resources" in (
        markdown.format_paragraphs(finding.commentary)
    )
    assert ("The ability to enumerate share names does not confirm access to their contents."
            in finding.commentary_note) is any(shares for shares, _, _ in observations)
    assert "No share names were observed on the affected systems." not in finding.commentary
    assert "session setup alone" not in finding.commentary
    assert sorted(finding.affected_assets) == hosts
    assert finding.evidence_in_commentary
    assert finding.evidence_table is not None
    assert "following assets" in finding.evidence_table.introduction
    assert "SMB sessions established with empty credentials" in finding.evidence_table.introduction
    assert [row[0].split(" (", 1)[0] for row in finding.evidence_table.rows] == hosts
    uniform_users = (
        len({users for _, users, _ in observations}) == 1
        and all(users and not shares and complete for shares, users, complete in observations)
    )
    for row, (shares, users, complete) in zip(finding.evidence_table.rows, observations):
        if users and not uniform_users:
            assert f"{users} {'user' if users == 1 else 'users'}" in row[0]
            assert ("users (incomplete)" in row[0]) is (not complete)
        if shares:
            assert f"{shares} {'share' if shares == 1 else 'shares'}" in row[0]
    assert not finding.evidence
    formatted = markdown.format_findings([finding])
    report = html.render_html([finding])
    assert "Affected Assets" not in formatted
    assert "Evidence" not in formatted
    assert "Affected Assets" not in report
    assert "<summary>Evidence</summary>" not in report
    assert "<h3>Evidence</h3>" not in report
    assert "Remediation" in report
    results.reset()


def test_smb_anonymous_list_counts_per_host_without_combining_accounts():
    same = [
        {
            "host": host, "anonymous_users": 513, "anonymous_shares": 0,
            "anonymous_users_complete": True,
        }
        for host in ("DC1", "DC2")
    ]
    table = unauthenticated._anonymous_smb_list(same)
    assert table.introduction == (
        "During the assessment, a total of 513 users were enumerated on each of the "
        "following assets via SMB sessions established with empty credentials:"
    )
    assert table.rows == [("DC1",), ("DC2",)]

    varied = [
        {
            "host": "DC1", "anonymous_users": 1, "anonymous_shares": 2,
            "anonymous_users_complete": False, "anonymous_shares_complete": True,
        },
        {"host": "DC2", "anonymous_users": 3, "anonymous_shares": 0},
        {"host": "DC3", "anonymous_users": 10, "anonymous_shares": 6},
    ]
    table = unauthenticated._anonymous_smb_list(varied)
    assert "counts are per asset" in table.introduction
    assert table.rows == [
        ("DC1 (1 user (incomplete), 2 shares)",),
        ("DC2 (3 users)",),
        ("DC3 (10 users, 6 shares)",),
    ]


def test_smb_anonymous_note_follows_uniform_account_list_in_all_exports(monkeypatch, tmp_path):
    results.reset()
    monkeypatch.setattr(unauthenticated, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    monkeypatch.setattr(
        unauthenticated, "load_domain_computers", lambda: ["DC1", "DC2", "HOST"]
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["DC1", "DC2"])
    monkeypatch.setattr(
        unauthenticated, "filter_hosts_without_dns", lambda hosts, *_args: (hosts, [], [])
    )
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)

    def configuration(host, *_args, **_kwargs):
        return {
            "host": host,
            "signing": (
                "[yellow]⚠ Unknown[/yellow]" if host == "HOST" else "[green]✓ Enabled[/green]"
            ),
            "smbv1": "[green]✓ Disabled[/green]",
            "null_auth": True, "anonymous_shares": None,
            "anonymous_users": 513 if host.startswith("DC") else None,
            "anonymous_users_complete": True, "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    try:
        unauthenticated.run_smb_checks()
        finding = next(f for f in results._findings if f.id == "SMB-003")
        rendered = markdown.format_finding_sections(finding)["Commentary"]
        report = html.render_html([finding])
        description = json_report.integration_finding(finding)["description"]
        expected = (
            "During the assessment, a total of 513 users were enumerated on each of the "
            "following assets via SMB sessions established with empty credentials:"
        )
        note = "A total of one host could not be fully assessed"
        assert expected in rendered
        assert "- DC1\n- DC2" in rendered and "DC1 (513 users)" not in rendered
        assert rendered.index("- DC2") < rendered.index("**Note**: " + note)
        assert report.index("<li>DC2</li>") < report.index("<strong>Note</strong>: " + note)
        assert description.index("- DC2") < description.index("**Note**: " + note)
        assert "No share names were observed" not in rendered
    finally:
        results.reset()


@pytest.mark.parametrize(("shares", "users"), [(False, True), (True, False), (True, True)])
def test_smb_anonymous_screenshot_highlights_only_successful_enumeration(
    monkeypatch, tmp_path, shares, users
):
    results.reset()
    monkeypatch.setattr(unauthenticated, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)

    def configuration(host, *_args, **_kwargs):
        output = (
            f"Target: {host}\n"
            "Session: SMB login with empty username and password (identity unverified)\n\n"
            "Method: SRVS RPC share-name enumeration\nShares:\n"
            + ("  public\n" if shares else "Result: share enumeration denied\n")
            + "\nMethod: SAMR RPC account enumeration\nUsers:\n"
            + ("  alice\n" if users else "Result: user enumeration denied\n")
        )
        append_captured_evidence([
            unauthenticated.CheckEvidence(f"smb-anonymous-enumeration-{host}", [], output, "")
        ])
        return {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": None, "empty_auth": True,
            "anonymous_shares": int(shares), "anonymous_users": int(users),
            "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    unauthenticated.run_smb_checks()
    finding = next(finding for finding in results._findings if finding.id == "SMB-003")
    step = finding.screenshot_steps[0]
    assert finding.commentary_excerpts[0].output == step.output
    assert finding.commentary_excerpts[0].language == "text"
    rendered = html._highlight_output(step)
    assert step.table is None
    assert "Target: DC" in step.output
    assert (
        "Session: SMB login with empty username and password (identity unverified)"
    ) in step.output
    assert not finding.technical_details
    for label, item, successful in (
        ("SRVS RPC share-name", "public", shares),
        ("SAMR RPC account", "alice", users),
    ):
        if successful:
            assert label in step.output
            assert f"  {item}" in step.output
        else:
            assert label not in step.output
    assert rendered.count('<mark class="screenshot-proof">') == (
        int(shares) + int(users)
    )
    assert "enumeration denied" not in step.output
    results.reset()






def test_ldap_anonymous_evidence_limits_results_and_marks_missing_rows(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    records = [
        unauthenticated.CheckEvidence(
            "ldap-DC", [], "standalone login", "",
        ),
        unauthenticated.CheckEvidence(
            "ldap-anonymous-users-DC", [],
            "Target: DC\nBind: NTLM/SASL with empty username and password\n"
            "Filter: (sAMAccountType=805306368)\n"
            "Search response: success; 12 user entries returned\nUsers:\n"
            + "".join(f"  user{i:02}\n" for i in range(12)), "",
        )
    ]
    result = [{"dc_hostname": "DC", "anonymous_bind": "[red]✗ Permitted[/red]"}]
    unauthenticated._show_anonymous_evidence(records, result, "ldap")
    text = output.getvalue()
    assert "[LDAP User Enumeration - Empty Credentials]" in text
    assert "User entries returned with empty credentials" not in text
    assert "Target: DC" in text
    assert "Bind: NTLM/SASL with empty username and password" in text
    assert "Filter: (sAMAccountType=805306368)" in text
    assert "$ nxc" not in text
    assert "standalone login" not in text
    assert "12 user entries returned" in text
    assert "user09" in text and "user10" not in text
    monkeypatch.setattr(console_helpers, "console", unauthenticated.console)
    console_helpers.print_section("Password Policy")
    assert re.search(r"\.\.\. 2 additional row\(s\) omitted\. *\n\n\[Password Policy\]\n",
                     output.getvalue())

    output.seek(0)
    output.truncate()
    records[1] = unauthenticated.CheckEvidence(
        "ldap-anonymous-users-DC", [], "search denied", "",
    )
    unauthenticated._show_anonymous_evidence(records, result, "ldap")
    assert output.getvalue() == ""


def test_missing_anonymous_evidence_leaves_section_spacing_to_heading(monkeypatch):
    output = io.StringIO()
    console = Console(file=output)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(console_helpers, "console", console)
    console.print("Table")
    unauthenticated._show_anonymous_evidence([], [], "ldap")
    console_helpers.print_section("Password Policy")
    assert output.getvalue() == "Table\n\n[Password Policy]\n\n"


def test_anonymous_evidence_separates_records_without_trailing_blank(monkeypatch):
    output = io.StringIO()
    console = Console(file=output, width=200)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(console_helpers, "console", console)
    records = [
        unauthenticated.CheckEvidence("ldap-DC", [], "first output", ""),
        unauthenticated.CheckEvidence(
            "ldap-anonymous-users-DC", [], "Bind: empty credentials\nUsers:\n  alice", ""
        ),
    ]
    unauthenticated._show_anonymous_evidence(
        records, [{"dc_hostname": "DC", "anonymous_bind": "[red]✗ Permitted[/red]"}], "ldap"
    )
    console_helpers.print_section("Next")
    text = output.getvalue()
    assert "first output" not in text
    assert re.search(r"Bind: empty credentials *\nUsers:.*\n  alice *\n\n\[Next\]\n", text)


@pytest.mark.parametrize("with_host", [False, True])
@pytest.mark.parametrize("with_evidence", [False, True])
@pytest.mark.parametrize("needs_auth", [False, True])
def test_smb_progress_and_heading_spacing(
    monkeypatch, tmp_path, with_host, with_evidence, needs_auth
):
    output = io.StringIO()
    console = Console(file=output, width=200)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(console_helpers, "console", console)
    monkeypatch.setattr(unauthenticated, "print_section", console_helpers.print_section)
    monkeypatch.setattr(
        unauthenticated, "progress",
        lambda message: (console.print(f"PROGRESS: {message}") or nullcontext()),
    )
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(
        unauthenticated, "load_domain_computers", lambda: ["DC"] + (["HOST"] if with_host else [])
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["DC"])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "_check_share_access", lambda *_args: [])
    monkeypatch.setattr(unauthenticated, "print_info", lambda message: console.print(message))
    monkeypatch.setattr(
        unauthenticated, "authenticate_standard_user",
        lambda **_kwargs: (console.print("Authentication succeeded.") or "secret"),
    )

    def configuration(host, *_args, **_kwargs):
        if with_evidence and host == "DC":
            append_captured_evidence([
                unauthenticated.CheckEvidence(
                    "smb-anonymous-enumeration-DC", [],
                    "Method: SRVS RPC\nShares:\n  public evidence", "",
                )
            ])
        return {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": with_evidence and host == "DC",
            "guest_auth": False, "anonymous_shares": 1 if with_evidence and host == "DC" else 0,
            "anonymous_users": 0, "anonymous_incomplete": [],
        }

    monkeypatch.setattr(unauthenticated, "smb_configuration_check", configuration)
    console.print("Previous prompt")
    unauthenticated.run_smb_checks(None if needs_auth else "secret")
    text = output.getvalue()
    assert "Previous prompt\n\nPROGRESS: Checking SMB configuration for Domain Controllers" in text
    if with_evidence:
        following = (
            "PROGRESS: Checking SMB configuration for hosts"
            if with_host else "[SMB Checks - Hosts]"
        )
        assert re.search(rf"evidence *\n\n{re.escape(following)}", text)
    assert "\n\n[SMB Host Details]" in text
    assert "PROGRESS: Checking SMB share access" in text
    if needs_auth:
        assert "Authentication succeeded.\n\nPROGRESS: Checking SMB share access" in text
    assert "\n\n\n[SMB Checks - Hosts]" not in text


def test_smb_without_hosts_does_not_add_blank_before_next_heading(monkeypatch, tmp_path):
    output = io.StringIO()
    console = Console(file=output)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(console_helpers, "console", console)
    monkeypatch.setattr(unauthenticated, "print_section", console_helpers.print_section)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: [])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    unauthenticated.run_smb_checks()
    console_helpers.print_section("Next")
    assert "\n\n[Next]\n" in output.getvalue()
    assert "\n\n\n[Next]\n" not in output.getvalue()


def test_tombstone_progress_is_separated_from_previous_output(monkeypatch):
    output = io.StringIO()
    console = Console(file=output)
    monkeypatch.setattr(unauthenticated, "console", console)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(
        unauthenticated, "progress",
        lambda message: (console.print(f"PROGRESS: {message}") or nullcontext()),
    )
    monkeypatch.setattr(unauthenticated, "track_items", lambda items, _label: items)

    def stop_after_progress(*_args):
        raise ValueError("stop")

    monkeypatch.setattr(unauthenticated, "tombstone_check", stop_after_progress)
    console.print("Previous output")
    with pytest.raises(ValueError, match="stop"):
        unauthenticated.run_tombstone_checks("secret")
    assert (
        "Previous output\n\nPROGRESS: Checking Standard User access to deleted objects..."
    ) in output.getvalue()


def test_ldap_selects_one_sample_with_users_over_unconfirmed_results(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    records = [
        unauthenticated.CheckEvidence(
            "ldap-anonymous-users-DC1", [], "search denied", "",
        ),
        unauthenticated.CheckEvidence(
            "ldap-anonymous-users-DC2", [], "Target: DC2\nUsers:\n  alice", "",
        ),
        unauthenticated.CheckEvidence(
            "ldap-anonymous-users-DC3", [], "Target: DC3\nUsers:\n  bob", "",
        ),
    ]
    results = [
        {"dc_hostname": host, "anonymous_bind": "[red]✗ Permitted[/red]"}
        for host in ("DC1", "DC2", "DC3")
    ]
    unauthenticated._show_anonymous_evidence(records, results, "ldap")
    text = output.getvalue()
    assert text.count("[LDAP User Enumeration - Empty Credentials]") == 1
    assert "Target: DC2" in text
    assert "alice" in text and "bob" not in text
