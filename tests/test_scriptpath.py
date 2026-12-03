import io
import struct
from contextlib import nullcontext

import pytest
from impacket.ldap.ldaptypes import (
    ACCESS_ALLOWED_ACE,
    ACCESS_MASK,
    ACE,
    ACL,
    LDAP_SID,
    SR_SECURITY_DESCRIPTOR,
)
from impacket.smb3 import SessionError as SMB3SessionError
from impacket.smbconnection import SessionError
from rich.console import Console

from ad_kit.checks import scriptpath
from ad_kit.commands import check
from ad_kit.commands.checks import hosts
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import Finding


def test_scriptpath_check_reports_paths_and_writable_scripts(monkeypatch):
    queries = []
    monkeypatch.setattr(
        scriptpath, "authenticated_ldap_search",
        lambda *args: (queries.append(args) or [object()], "DC01"),
    )
    monkeypatch.setattr(scriptpath, "ldap_attributes", lambda _row: {
        "samaccountname": [b"OPAL_POPE"], "scriptpath": [b"test.ps1"],
    })
    monkeypatch.setattr(
        scriptpath,
        "_inspect_resolved_path",
        lambda *args: {
            "acl_entries": ["ALLOW S-1-5-21-1-2-3-1000: WRITE_DATA"],
            "standard_user_writable": "Yes",
            "error": None,
        },
    )

    results, findings = scriptpath.scriptpath_check(
        "192.0.2.1",
        ["192.0.2.1"],
        ["DC01.example.test"],
        "example.test",
        "poppy",
        "Password123!",
    )

    assert results[0]["resolved_path"] == (
        "\\\\192.0.2.1\\NETLOGON\\test.ps1"
    )
    assert results[0]["standard_user_writable"] == "Yes"
    assert [finding.id for finding in findings] == ["SCRIPT-001"]
    assert "`NETLOGON`" in findings[0].commentary
    assert "for one script assignment" in findings[0].commentary
    assert findings[0].evidence == []
    assert findings[0].evidence_in_commentary
    table = findings[0].evidence_table
    assert table.introduction == (
        "The Standard User `poppy` was granted write or append access to "
        "the following login script:"
    )
    assert table.columns == ("Asset", "Assigned User")
    assert table.rows == [(r"\\192.0.2.1\NETLOGON\test.ps1", "OPAL_POPE")]
    card = findings[0].screenshot_evidence[0]
    assert card.fields == [
        ("User", "OPAL_POPE"),
        ("Script", r"\\192.0.2.1\NETLOGON\test.ps1"),
        ("Access", "Write or append permitted"),
    ]
    assert queries == [(
        "get-scriptpath", "192.0.2.1", "example.test", "poppy", "Password123!",
        "(scriptPath=*)", ["sAMAccountName", "scriptPath"],
    )]


def test_scriptpath_commentary_counts_writable_assignments_not_distinct_paths(monkeypatch):
    rows = [
        {"samaccountname": [name.encode()], "scriptpath": [path.encode()]}
        for name, path in (("alice", "shared.bat"), ("bob", "shared.bat"), ("eve", "denied.bat"))
    ]
    monkeypatch.setattr(scriptpath, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    monkeypatch.setattr(scriptpath, "ldap_attributes", lambda row: row)
    monkeypatch.setattr(
        scriptpath, "_inspect_resolved_path",
        lambda _server, _share, path, *_args: {
            "acl_entries": [], "standard_user_writable": "No" if path == "denied.bat" else "Yes",
            "error": None,
        },
    )
    _, findings = scriptpath.scriptpath_check(
        "dc", ["dc"], ["dc.example.test"], "example.test", "user", "password",
    )
    assert "for two script assignments" in findings[0].commentary


def test_scriptpath_rejects_missing_path_before_smb_checks(monkeypatch):
    monkeypatch.setattr(scriptpath, "authenticated_ldap_search", lambda *_args: ([object()], "dc"))
    monkeypatch.setattr(scriptpath, "ldap_attributes", lambda _row: {
        "samaccountname": [b"alice"],
    })
    monkeypatch.setattr(
        scriptpath, "_inspect_resolved_path",
        lambda *_args: pytest.fail("SMB must not be queried for malformed LDAP results"),
    )
    with pytest.raises(CheckExecutionError, match="script path"):
        scriptpath.scriptpath_check("dc", ["dc"], ["dc"], "example.test", "user", "password")


def test_scriptpath_resolution_rejects_untrusted_unc_and_traversal():
    allowed_hosts = scriptpath._allowed_smb_hosts(
        "example.test",
        ["192.0.2.1"],
        ["DC01.example.test"],
    )

    assert scriptpath._resolve_script_path(
        "test.ps1",
        "192.0.2.1",
        "example.test",
        allowed_hosts,
    ) == ("192.0.2.1", "NETLOGON", "test.ps1")
    assert scriptpath._resolve_script_path(
        r"\\outside.example\share\test.ps1",
        "192.0.2.1",
        "example.test",
        allowed_hosts,
    ) is None
    assert scriptpath._resolve_script_path(
        r"..\outside.ps1",
        "192.0.2.1",
        "example.test",
        allowed_hosts,
    ) is None
    assert scriptpath._resolve_script_path(
        r"\\example.test\NETLOGON\test.ps1",
        "192.0.2.1",
        "example.test",
        allowed_hosts,
    ) == ("192.0.2.1", "NETLOGON", "test.ps1")


def test_write_access_probe_opens_then_closes_without_writing():
    class FakeConnection:
        def __init__(self):
            self.opened_access = []
            self.closed = []

        def openFile(self, tree_id, path, **kwargs):
            self.opened_access.append(kwargs["desiredAccess"])
            return b"handle"

        def closeFile(self, tree_id, handle):
            self.closed.append(handle)

        def writeFile(self, *args, **kwargs):
            raise AssertionError("The permission probe must not write.")

    connection = FakeConnection()
    result = scriptpath._probe_write_access(
        connection,
        1,
        "test.ps1",
    )

    assert result == ("Yes", None, ["write", "append"])
    assert connection.opened_access == [
        scriptpath.FILE_WRITE_DATA,
        scriptpath.FILE_APPEND_DATA,
    ]
    assert connection.closed == [b"handle", b"handle"]


def test_missing_script_file_is_reported_without_crashing(monkeypatch):
    class MissingFileConnection:
        def __init__(self):
            self.open_count = 0

        def login(self, username, password, domain):
            pass

        def connectTree(self, share):
            return 1

        def openFile(self, *args, **kwargs):
            self.open_count += 1
            raise SessionError(scriptpath.STATUS_OBJECT_NAME_NOT_FOUND)

        def disconnectTree(self, tree_id):
            pass

        def logoff(self):
            pass

    connection = MissingFileConnection()
    monkeypatch.setattr(
        scriptpath,
        "SMBConnection",
        lambda *args, **kwargs: connection,
    )

    result = scriptpath._inspect_resolved_path(
        "192.0.2.1",
        "NETLOGON",
        "missing.ps1",
        "poppy",
        "password",
        "example.test",
        "192.0.2.1",
    )

    assert result["standard_user_writable"] == "Unknown"
    assert "not found" in result["error"]
    assert connection.open_count == 1


def test_acl_query_uses_security_information_class_and_closes_handle(monkeypatch):
    class Connection:
        def __init__(self):
            self.closed = []
            self.query = None

        def openFile(self, *args, **kwargs):
            return b"handle"

        def getDialect(self):
            return 0x0311

        def getSMBServer(self):
            return self

        def queryInfo(self, tree_id, handle, **kwargs):
            self.query = kwargs
            return b"descriptor"

        def closeFile(self, tree_id, handle):
            self.closed.append(handle)

    connection = Connection()
    monkeypatch.setattr(scriptpath, "_format_security_descriptor", lambda data: ["ACL"])
    assert scriptpath._read_file_acl(connection, 1, "test.ps1") == ["ACL"]
    assert connection.query["infoType"] == scriptpath.SMB2_0_INFO_SECURITY
    assert connection.query["fileInfoClass"] == 0
    assert connection.closed == [b"handle"]


def test_raw_smb3_acl_error_is_reported_and_write_probe_continues(monkeypatch):
    class Connection:
        def __init__(self):
            self.closed = []

        def login(self, *args):
            pass

        def connectTree(self, share):
            return 1

        def openFile(self, *args, **kwargs):
            return b"handle"

        def getDialect(self):
            return 0x0311

        def getSMBServer(self):
            return self

        def queryInfo(self, *args, **kwargs):
            raise SMB3SessionError(0xC000000D)

        def closeFile(self, tree_id, handle):
            self.closed.append(handle)

        def disconnectTree(self, tree_id):
            pass

        def logoff(self):
            pass

    connection = Connection()
    monkeypatch.setattr(scriptpath, "SMBConnection", lambda *args, **kwargs: connection)
    monkeypatch.setattr(scriptpath, "_resolve_host", lambda *_args: "192.0.2.2")
    result = scriptpath._inspect_resolved_path(
        "dc", "NETLOGON", "test.ps1", "user", "password", "example.test", "192.0.2.1"
    )
    assert result["standard_user_writable"] == "Yes"
    assert "ACL query failed (NTSTATUS 0xC000000D)" in result["error"]
    assert connection.closed == [b"handle"] * 3


def test_scriptpath_hostname_uses_dc_dns_and_preserves_remote_name(monkeypatch):
    calls = []

    def resolve(host, dns_server, domain):
        calls.append(("dns", host, dns_server, domain))
        return "192.0.2.2"

    def connect(host, address, *, timeout):
        calls.append(("smb", host, address, timeout))
        raise OSError("SMB unavailable")

    monkeypatch.setattr(scriptpath, "_resolve_host", resolve)
    monkeypatch.setattr(scriptpath, "SMBConnection", connect)
    result = scriptpath._inspect_resolved_path(
        "dc2.example.test", "NETLOGON", "test.ps1", "user", "password",
        "example.test", "192.0.2.1",
    )
    assert calls == [
        ("dns", "dc2.example.test", "192.0.2.1", "example.test"),
        ("smb", "dc2.example.test", "192.0.2.2", 10),
    ]
    assert result["standard_user_writable"] == "Unknown"
    assert "SMB unavailable" in result["error"]


def test_scriptpath_dns_failure_is_incomplete(monkeypatch):
    def resolve(*_args):
        raise scriptpath.dns.exception.Timeout("DNS unavailable")

    monkeypatch.setattr(scriptpath, "_resolve_host", resolve)
    monkeypatch.setattr(
        scriptpath, "SMBConnection", lambda *_args, **_kwargs: pytest.fail("unexpected SMB call")
    )
    result = scriptpath._inspect_resolved_path(
        "dc2.example.test", "NETLOGON", "test.ps1", "user", "password",
        "example.test", "192.0.2.1",
    )
    assert result["standard_user_writable"] == "Unknown"
    assert "DNS unavailable" in result["error"]


def test_scriptpath_acl_failure_is_recorded_as_incomplete(monkeypatch, tmp_path):
    output = io.StringIO()
    monkeypatch.setattr(hosts, "console", Console(file=output, width=160))
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(hosts, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "scriptpath_check", lambda *_args: ([{
        "username": "alice",
        "script_path": "test.ps1",
        "resolved_path": r"\\dc\NETLOGON\test.ps1",
        "acl_entries": ["ALLOW S-1-5-21-1-2-3-1000: WRITE_DATA"],
        "standard_user_writable": "Yes",
        "error": "ACL query failed (NTSTATUS 0xC000000D).",
    }], []))
    incomplete = []
    monkeypatch.setattr(
        hosts, "record_incomplete",
        lambda check, path, reason, *, notify: incomplete.append((check, path, reason)),
    )
    hosts.run_scriptpath_checks("password")
    assert incomplete == [
        ("scriptPath", r"\\dc\NETLOGON\test.ps1", "ACL query failed (NTSTATUS 0xC000000D).")
    ]
    assert "ACL query failed" in output.getvalue()
    assert "Notes" in output.getvalue()
    assert "WRITE_DATA" not in output.getvalue()
    assert "WRITE_DATA" in (tmp_path / "scriptpath-permissions.txt").read_text()


def test_scriptpath_console_distinguishes_denied_and_missing_files(monkeypatch, tmp_path):
    output = io.StringIO()
    monkeypatch.setattr(hosts, "console", Console(file=output, width=160))
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(hosts, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "scriptpath_check", lambda *_args: ([
        {"username": "alice", "script_path": "one.bat", "resolved_path": "one",
         "acl_entries": [], "standard_user_writable": "No", "error": None},
        {"username": "bob", "script_path": "two.bat", "resolved_path": "two",
         "acl_entries": [], "standard_user_writable": "Unknown", "error": "File not found"},
    ], []))
    gaps = []
    monkeypatch.setattr(hosts, "record_incomplete", lambda *args, **_kwargs: gaps.append(args))
    monkeypatch.setattr(hosts, "record_findings", lambda *_args: None)

    hosts.run_scriptpath_checks("password")

    assert "No" in output.getvalue() and "Unknown" in output.getvalue()
    assert gaps == [("scriptPath", "two", "File not found")]


@pytest.mark.parametrize("error", [None, "ACL query partly failed"])
def test_scriptpath_screenshot_focuses_on_granted_access_and_preserves_diagnostics(monkeypatch, tmp_path, error):
    output = io.StringIO()
    monkeypatch.setattr(check, "ui", Console(file=output, force_terminal=False, width=160))
    finding = Finding("SCRIPT-001", "Title", "Commentary", "Fix")
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(hosts, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(hosts, "record_incomplete", lambda *_args, **_kwargs: None)
    recorded = []

    def record(findings):
        recorded.extend(findings)
        check.results.record_findings(findings)

    monkeypatch.setattr(hosts, "record_findings", record)
    monkeypatch.setattr(hosts, "scriptpath_check", lambda *_args: ([{
        "username": "alice", "script_path": "test.ps1",
        "resolved_path": r"\\dc\NETLOGON\test.ps1",
        "acl_entries": ["ALLOW S-1-1-0: WRITE_DATA"],
        "standard_user_writable": "Yes", "error": error,
        "access": ["append"],
    }], [finding]))

    check.results.reset()
    try:
        check._run_step("scriptPath", lambda: hosts.run_scriptpath_checks("password"), None)
        summary = output.getvalue()
        assert "1 finding" in summary and "SCRIPT-001" in summary
        assert "script assignment" not in summary and "not writable" not in summary
    finally:
        check.results.reset()
    step = recorded[0].screenshot_steps[0]
    assert finding.commentary_excerpts[0].output == step.output
    assert finding.commentary_excerpts[0].language == "text"
    assert finding.commentary_excerpts[0].introduction == (
        "A summary of the captured SMB access-check results was:"
    )
    assert step.table is None and step.wide and not step.wrap
    assert "Granted access: append" in step.output
    assert r"Script: \\dc\NETLOGON\test.ps1" in step.output
    assert "ALLOW S-1-1-0: WRITE_DATA" not in step.output
    saved = (tmp_path / "scriptpath-permissions.txt").read_text(encoding="utf-8")
    assert "ALLOW S-1-1-0: WRITE_DATA" in saved
    assert ("ACL query partly failed" in recorded[0].commentary_note) == bool(error)
    assert not recorded[0].technical_details
    assert recorded[0].commentary_note_after_evidence


@pytest.mark.parametrize("with_result", [False, True])
def test_scriptpath_omits_empty_notes_column(monkeypatch, tmp_path, with_result):
    output = io.StringIO()
    monkeypatch.setattr(hosts, "console", Console(file=output, width=160))
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(hosts, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
    row = {
        "username": "alice", "script_path": "test.ps1", "resolved_path": "test.ps1",
        "acl_entries": [], "standard_user_writable": "No", "error": "",
    }
    monkeypatch.setattr(
        hosts, "scriptpath_check", lambda *_args: ([row] if with_result else [], [])
    )
    monkeypatch.setattr(hosts, "record_findings", lambda *_args: None)
    hosts.run_scriptpath_checks("password")
    assert "Notes" not in output.getvalue()
    assert ("alice" if with_result else "No scriptPath values found") in output.getvalue()


@pytest.mark.parametrize("with_finding", [False, True])
@pytest.mark.parametrize("check_name", ["nopac", "scriptpath"])
def test_host_check_tables_do_not_repeat_section_heading(
    monkeypatch, tmp_path, check_name, with_finding
):
    output = io.StringIO()
    monkeypatch.setattr(hosts, "console", Console(file=output, width=160))
    monkeypatch.setattr(hosts, "print_section", lambda title: print(f"[{title}]", file=output))
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(hosts, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(hosts, "record_findings", lambda *_args: None)
    findings = [Finding("TEST-001", "Test", "", "", affected_assets=["dc"])] if with_finding else []
    if check_name == "nopac":
        monkeypatch.setattr(hosts, "nopac_check", lambda *_args: ([{
            "dc_ip": "dc", "with_pac_size": 1800, "without_pac_size": 1700,
            "status": "Vulnerable" if with_finding else "Not vulnerable",
        }], findings))
        hosts.run_nopac_checks("password")
        heading, redundant_title, highlight = (
            "NoPAC Check", "NoPAC Assessment", "NoPAC vulnerability detected",
        )
        assert "TGT with PAC (bytes)" in output.getvalue()
    else:
        monkeypatch.setattr(hosts, "get_evidence_dir", lambda: tmp_path)
        monkeypatch.setattr(hosts, "scriptpath_check", lambda *_args: ([{
            "username": "alice", "script_path": "test.ps1", "resolved_path": "test.ps1",
            "acl_entries": [], "standard_user_writable": "Yes" if with_finding else "No",
            "error": "",
        }], findings))
        hosts.run_scriptpath_checks("password")
        heading, redundant_title, highlight = (
            "User Logon Script Paths", "User Logon Script Paths",
            "Logon script writable by Standard User",
        )
        assert "alice" in output.getvalue() and "test.ps1" in output.getvalue()
    text = output.getvalue()
    assert text.count(heading) == 1
    if redundant_title != heading:
        assert redundant_title not in text
    assert highlight not in text


def test_security_descriptor_without_dacl_is_reported_as_unrestricted():
    descriptor = struct.pack(
        "<BBHLLLL",
        1,
        0,
        0x8004,
        0,
        0,
        0,
        0,
    )

    assert scriptpath._format_security_descriptor(descriptor) == [
        "NULL DACL (unrestricted)"
    ]


def test_security_descriptor_formats_inherited_write_ace():
    sid = LDAP_SID()
    sid.fromCanonical("S-1-5-21-1-2-3-1000")

    access_mask = ACCESS_MASK()
    access_mask["Mask"] = scriptpath.FILE_WRITE_DATA

    allowed_ace = ACCESS_ALLOWED_ACE()
    allowed_ace["Mask"] = access_mask
    allowed_ace["Sid"] = sid

    ace = ACE()
    ace["AceType"] = 0
    ace["AceFlags"] = 0x10
    ace["Ace"] = allowed_ace
    ace["AceSize"] = len(allowed_ace.getData()) + 4

    dacl = ACL()
    dacl["AclRevision"] = 2
    dacl["Sbz1"] = 0
    dacl["Sbz2"] = 0
    dacl.aces = [ace]

    descriptor = SR_SECURITY_DESCRIPTOR()
    descriptor["Revision"] = b"\x01"
    descriptor["Sbz1"] = b"\x00"
    descriptor["Control"] = 0x8004
    descriptor["Sacl"] = b""
    descriptor["Dacl"] = dacl
    descriptor["OwnerSid"] = b""
    descriptor["GroupSid"] = b""

    assert scriptpath._format_security_descriptor(descriptor.getData()) == [
        "ALLOW S-1-5-21-1-2-3-1000: WRITE_DATA / ADD_FILE (inherited)"
    ]
