import io
import re
import threading
from contextlib import nullcontext

import pytest
from rich.console import Console

from ad_kit.checks import smb
from ad_kit.commands.checks import unauthenticated
from ad_kit.core import util
from ad_kit.core.checks import CheckEvidence, append_captured_evidence, capture_check_evidence
from ad_kit.reporting import html, json, markdown, results


def test_share_access_captures_evidence_from_parallel_workers(monkeypatch):
    def check(host, *_args):
        append_captured_evidence([
            CheckEvidence(f"smb-share-access-{host}", [], f"Target: {host}", "")
        ])
        return [], []

    monkeypatch.setattr(unauthenticated, "smb_share_access_check", check)
    with capture_check_evidence() as records, util.check_workers(2):
        unauthenticated._check_share_access(["one", "two"], "dc", "user", "password")
    assert [record.name for record in records] == [
        "smb-share-access-one", "smb-share-access-two",
    ]


def test_share_access_uses_read_only_opens_and_reports_partial_errors(monkeypatch, tmp_path):
    class Connection:
        def __init__(self, host, address, timeout):
            assert (host, address, timeout) == ("host", "192.0.2.2", 10)
            self.closed = False

        def login(self, username, password, domain):
            assert (username, password, domain) == ("user", "secret", "example.test")

        def isGuestSession(self):
            return False

        def getDialect(self):
            return smb.smb3structs.SMB2_DIALECT_311

        def getSMBServer(self):
            class Server:
                _Session = {"SessionFlags": 0}
                _Connection = {"ServerGuid": b"\x00" * 16}
            return Server()

        def listPath(self, name, path):
            if name == "Broken":
                raise OSError("read failed")
            return []

        def connectTree(self, name):
            return name

        def openFile(self, tree, path, **options):
            assert path == "\\"
            assert options["creationDisposition"] == smb.smb3structs.FILE_OPEN
            if tree == "Writable" and options["desiredAccess"] == smb.smb3structs.FILE_ADD_FILE:
                return 1
            raise smb.SessionError(smb.nt_errors.STATUS_ACCESS_DENIED)

        def closeFile(self, tree, handle):
            assert (tree, handle) == ("Writable", 1)

        def disconnectTree(self, tree):
            pass

        def close(self):
            self.closed = True

    connections = []

    def connect(*args, **kwargs):
        connection = Connection(*args, **kwargs)
        connections.append(connection)
        return connection

    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", connect)
    monkeypatch.setattr(smb, "_share_names", lambda _connection: (
        [("Writable", 0), ("Broken", 0), ("IPC$", 3)], None, False
    ))
    shares, errors = smb.smb_share_access_check(
        "host", "192.0.2.1", "user", "secret", "example.test"
    )
    assert shares == [
        {"name": "Writable", "permissions": ("READ", "WRITE")},
        {"name": "IPC$", "permissions": ("READ",)},
    ]
    assert errors == ["Broken: read probe failed: read failed"]
    assert connections[0].closed
    evidence = (tmp_path / "smb-share-access-host.txt").read_text()
    assert "secret" not in evidence and "read failed" in evidence


@pytest.mark.parametrize("guid,server_name,dialect,confirmed,error", [
    (b"\x01" * 16, "dc.example.test", smb.smb3structs.SMB2_DIALECT_311, True, False),
    (b"\x00" * 16, "dc.example.test", smb.smb3structs.SMB2_DIALECT_311, False, False),
    (b"\x01" * 16, "", smb.smb3structs.SMB2_DIALECT_311, False, False),
    (b"\x01", "dc.example.test", smb.smb3structs.SMB2_DIALECT_311, False, True),
    (b"\x01" * 16, "dc.example.test", smb.smb.SMB_DIALECT, False, False),
])
def test_share_access_records_confirmed_server_identity_without_losing_permissions(
    monkeypatch, tmp_path, guid, server_name, dialect, confirmed, error,
):
    class Connection:
        def login(self, *_args):
            pass

        def isGuestSession(self):
            return False

        def getDialect(self):
            return dialect

        def getSMBServer(self):
            class Server:
                _Session = {"SessionFlags": 0}
                _Connection = {"ServerGuid": guid}
            return Server()

        def getServerDNSHostName(self):
            return server_name

        def close(self):
            pass

    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", lambda *_args, **_kwargs: Connection())
    monkeypatch.setattr(smb, "_share_names", lambda *_args: ([("Ventrus", 0)], None, False))
    monkeypatch.setattr(smb, "_share_permissions", lambda *_args: (("READ", "WRITE"), []))
    shares, errors = smb.smb_share_access_check("example.test", "dc", "user", "password")
    assert shares[0]["permissions"] == ("READ", "WRITE")
    assert shares[0].get("server_name") == ("DC.EXAMPLE.TEST" if confirmed else None)
    assert shares[0].get("server_guid") == (guid.hex() if confirmed else None)
    assert bool(errors) is error
    if error:
        assert "invalid server GUID" in errors[0]
    evidence = (tmp_path / "smb-share-access-example.test.txt").read_text()
    assert "Target: example.test" in evidence
    assert ("SMB server: DC.EXAMPLE.TEST" in evidence) is confirmed
    assert ("aliases kept separate" in evidence) is not confirmed


@pytest.mark.parametrize("second_identity,second_permissions,rows", [
    ({"server_guid": "one", "server_name": "DC.EXAMPLE.TEST"}, ("READ", "WRITE"), 1),
    ({"server_guid": "two", "server_name": "DC.EXAMPLE.TEST"}, ("READ", "WRITE"), 2),
    ({"server_guid": "one", "server_name": "OTHER.EXAMPLE.TEST"}, ("READ", "WRITE"), 2),
    ({}, ("READ", "WRITE"), 2),
    ({"server_guid": "one", "server_name": "DC.EXAMPLE.TEST"}, ("WRITE (ACL)",), 2),
])
def test_share_aliases_require_matching_server_identity_and_permissions(
    second_identity, second_permissions, rows,
):
    entries = [
        ("dc.example.test", {"name": "Ventrus", "permissions": ("READ", "WRITE"),
                             "server_guid": "one", "server_name": "DC.EXAMPLE.TEST"}),
        ("example.test", {"name": "ventrus", "permissions": second_permissions, **second_identity}),
    ]
    consolidated, aliases = unauthenticated._consolidate_share_access(entries)
    assert len(consolidated) == rows
    if rows == 1:
        assert consolidated[0][0] == "DC.EXAMPLE.TEST"
        assert aliases == {"DC.EXAMPLE.TEST": {"dc.example.test", "example.test"}}
    else:
        assert len(consolidated) == 2
        assert consolidated[1][1]["permissions"] == second_permissions


def test_share_access_rejects_guest_and_redacts_errors(monkeypatch, tmp_path):
    class Connection:
        def login(self, *_args):
            pass

        def isGuestSession(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")
    monkeypatch.setattr(smb, "SMBConnection", lambda *_args, **_kwargs: Connection())
    shares, errors = smb.smb_share_access_check("host", "192.0.2.1", "user", "secret")
    assert not shares and "Guest" in errors[0]
    assert "secret" not in (tmp_path / "smb-share-access-host.txt").read_text()


def test_share_access_handles_impacket_no_answer(monkeypatch, tmp_path):
    monkeypatch.setattr(smb, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(smb, "_resolve_host", lambda *_args: "192.0.2.2")

    def no_answer(*_args, **_kwargs):
        raise Exception("No answer!")

    monkeypatch.setattr(smb, "SMBConnection", no_answer)
    shares, errors = smb.smb_share_access_check(
        "host", "192.0.2.1", "user", "secret"
    )

    assert not shares
    assert errors == ["Share access check failed: SMB connection failed: No answer!"]
    evidence = (tmp_path / "smb-share-access-host.txt").read_text()
    assert "Share access check failed: SMB connection failed: No answer!" in evidence


def test_share_rpc_pagination_retains_partial_results(monkeypatch):
    class RPC:
        def disconnect(self):
            pass

    class Connection:
        def getRemoteHost(self):
            return "192.0.2.2"

    response = {
        "ErrorCode": smb.system_errors.ERROR_MORE_DATA,
        "ResumeHandle": 7,
        "InfoStruct": {"ShareInfo": {"Level1": {"Buffer": [
            {"shi1_netname": "public\x00", "shi1_type": 0}
        ]}}},
    }

    def page(_rpc, _level, *, resumeHandle, serverName):
        assert serverName == "\\\\192.0.2.2"
        if resumeHandle == 0:
            raise smb.DCERPCException(error_code=smb.system_errors.ERROR_MORE_DATA, packet=response)
        raise OSError("connection lost")

    monkeypatch.setattr(smb, "_rpc", lambda *_args: RPC())
    monkeypatch.setattr(smb.srvs, "hNetrShareEnum", page)
    shares, error, denied = smb._share_names(Connection())
    assert shares == [("public", 0)]
    assert "connection lost" in error and not denied


def test_share_rpc_accepts_an_empty_null_buffer(monkeypatch):
    class RPC:
        def disconnect(self):
            pass

    class Connection:
        def getRemoteHost(self):
            return "192.0.2.2"

    monkeypatch.setattr(smb, "_rpc", lambda *_args: RPC())
    monkeypatch.setattr(smb.srvs, "hNetrShareEnum", lambda *_args, **_kw: {
        "ErrorCode": 0, "InfoStruct": {"ShareInfo": {"Level1": {"Buffer": 0}}},
    })
    assert smb._share_names(Connection()) == ([], None, False)


















@pytest.mark.parametrize("workers", [1, 4, 16])
def test_parallel_share_checks_are_bounded_and_keep_host_order(monkeypatch, workers):
    barrier = threading.Barrier(workers)
    lock = threading.Lock()
    active = 0
    peak = 0
    started = []
    main_thread = threading.get_ident()
    progress_threads = []
    hosts = [f"host-{i}" for i in range(workers + 1)]

    def check(host, *_args):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
            started.append(host)
        if host in hosts[:workers]:
            barrier.wait(timeout=5)
        with lock:
            active -= 1
        return [{"name": host, "permissions": ("READ",)}], []

    def track(items, _label):
        for item in items:
            progress_threads.append(threading.get_ident())
            yield item

    monkeypatch.setattr(unauthenticated, "smb_share_access_check", check)
    monkeypatch.setattr(util, "track_items", track)
    with util.check_workers(workers):
        checked = unauthenticated._check_share_access(
            [*hosts, hosts[0].upper() + "."], "dc", "user", "secret"
        )
    assert peak == workers
    assert sorted(started) == sorted(hosts)
    assert [host for host, _, _ in checked] == hosts
    assert progress_threads == [main_thread] * len(hosts)


def test_share_table_and_finding_only_include_write_related_permissions(monkeypatch, tmp_path):
    results.reset()
    output = io.StringIO()
    messages = []
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    monkeypatch.setattr(
        unauthenticated, "print_info",
        lambda message: (messages.append(message), print(f"[*] {message}", file=output)),
    )
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "track_items", lambda items, _label: items)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(
        unauthenticated, "load_domain_computers", lambda: ["host-A", "host-B", "host-C"]
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        unauthenticated, "smb_configuration_check", lambda host, *_args, **_kwargs: {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": False,
            "anonymous_shares": None, "anonymous_users": None, "anonymous_incomplete": [],
        },
    )
    shares = {
        "host-A": [
            {"name": "ipc$", "permissions": ("READ",)},
            {"name": "PrInT$", "permissions": ("READ",)},
            {"name": "Read Only", "permissions": ("READ",)},
            {"name": "SYSVOL", "permissions": ("READ",)},
            {"name": "Writable", "permissions": ("READ", "WRITE")},
            {"name": "Shared", "permissions": ("READ", "WRITE")},
            {"name": "Reversed", "permissions": ("WRITE", "READ")},
            {"name": "ACL", "permissions": ("READ", "WRITE (ACL)")},
        ],
        "host-B": [
            {"name": "IPC$", "permissions": ("READ", "WRITE")},
            {"name": "print$", "permissions": ("WRITE (SUBDIR)",)},
        ],
        "host-C": [
            {"name": "IPC$", "permissions": ("READ",)},
            {"name": "print$", "permissions": ("READ",)},
        ],
    }
    monkeypatch.setattr(
        unauthenticated, "smb_share_access_check", lambda host, *_args: (shares[host], [])
    )

    unauthenticated.run_smb_checks("secret")
    table = output.getvalue().split("SMB Checks - Share Access", 1)[1]
    assert "Shares" in table and "Permissions" in table
    assert table.count("host-A") == 1 and table.count("host-B") == 1
    assert "host-C" not in table and "ipc$" not in table and "PrInT$" not in table
    assert any("Read Only, SYSVOL" in line and "READ" in line for line in table.splitlines())
    assert any("Writable, Shared" in line and "READ, WRITE" in line for line in table.splitlines())
    assert any("ACL" in line and "WRITE (ACL)" in line for line in table.splitlines())
    assert any("IPC$" in line and "READ, WRITE" in line for line in table.splitlines())
    assert any("print$" in line and "WRITE (SUBDIR)" in line for line in table.splitlines())
    assert len(messages) == 1
    assert "Read-only IPC$ and print$ shares are omitted" in messages[0]
    assert "evidence directory" not in messages[0]
    assert "Standard User has write-related SMB share permissions" not in table
    assert re.search(r"┘ *\n\[\*\] Read-only IPC\$ and print\$", table)
    finding = next(finding for finding in results._findings if finding.id == "SMB-004")
    assert "identified multiple shares" in finding.commentary
    assert "authenticated as `user` (standard user)" in finding.commentary
    assert "access control lists (ACLs)" in markdown.format_paragraphs(finding.commentary)
    assert finding.evidence_table is not None
    assert finding.evidence_table.columns == ("Hostname or IP address", "Share(s)", "Permissions")
    assert finding.evidence_table.rows == [
        ("host-A", "Writable, Shared, Reversed", "READ, WRITE"),
        ("host-A", "ACL", "READ, WRITE (ACL)"),
        ("host-B", "IPC$", "READ, WRITE"),
        ("host-B", "print$", "WRITE (SUBDIR)"),
    ]
    assert finding.evidence_in_commentary
    assert finding.affected_assets == ["host-A", "host-B"]
    rendered = markdown.format_findings([finding])
    assert "Affected Assets" not in rendered
    assert "**Note**: No files were created or modified for this check." in rendered
    assert "suggesting files may be created there" in rendered
    assert "may allow the user to grant themselves write access" in rendered
    assert "`WRITE (SUBDIR)` indicates" in rendered
    assert "| Hostname or IP address | Share(s) | Permissions |" in rendered
    assert "| --- | --- | --- |" in rendered
    assert "| host-A | Writable, Shared, Reversed | READ, WRITE |" in rendered
    assert "| host-B | print$ | WRITE (SUBDIR) |" in rendered
    report = html.render_html([finding])
    assert "<summary>Evidence</summary>" not in report
    assert "<h3>Evidence</h3>" not in report
    assert "<strong>Note</strong>:" in report
    assert "suggesting files may be created there" in report
    assert "may allow the user to grant themselves write access" in report
    assert "<th>Hostname or IP address</th><th>Share(s)</th><th>Permissions</th>" in report
    assert "<td>Writable, Shared, Reversed</td>" in report
    assert "Affected Assets" not in report
    json.reset()
    json.collect([finding])
    description = json.get_findings()[0]["description"]
    assert "**Note**: No files were created or modified for this check." in description
    assert "suggesting files may be created there" in description
    assert "may allow the user to grant themselves write access" in description
    for export in (rendered, report, description):
        assert "No files were created or modified for this check." in export
        for permission in ("WRITE", "WRITE (ACL)", "WRITE (SUBDIR)"):
            assert f"`{permission}` indicates" in export
    json.reset()
    results.reset()


@pytest.mark.parametrize("domain_alias", [False, True])
def test_share_access_screenshot_shows_one_dc_and_one_host_sample(monkeypatch, tmp_path, domain_alias):
    results.reset()
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    monkeypatch.setattr(unauthenticated, "print_info", lambda message: None)
    monkeypatch.setattr(unauthenticated, "print_section", lambda title: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "track_items", lambda items, _label: items)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(
        unauthenticated, "load_domain_computers",
        lambda: ["dc-A", "dc-B", "host-A", "host-B"],
    )
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: ["dc-A", "dc-B"])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        unauthenticated, "smb_configuration_check", lambda host, *_args, **_kwargs: {
            "host": host, "signing": "[green]✓ Enabled[/green]",
            "smbv1": "[green]✓ Disabled[/green]", "null_auth": False,
            "anonymous_shares": None, "anonymous_users": None, "anonymous_incomplete": [],
        },
    )
    shares = {host: [{"name": "Writable", "permissions": ("READ", "WRITE")}]
              for host in ("dc-A", "dc-B", "host-A", "host-B")}
    if domain_alias:
        monkeypatch.setattr(
            unauthenticated, "load_domain_computers",
            lambda: ["dc-A", "example.test", "host-A", "host-B"],
        )
        shares["example.test"] = shares.pop("dc-B")
        for host in ("dc-A", "example.test"):
            shares[host][0].update({"server_guid": "one", "server_name": "dc-A"})

    def check(host, *_args):
        append_captured_evidence([
            CheckEvidence(
                f"smb-share-access-{host}", [],
                f"Target: {host}\nMethod: authenticated SMB and SRVS RPC; no files created\n"
                "Share: Writable; permissions: READ, WRITE", "",
            )
        ])
        return shares[host], []

    monkeypatch.setattr(unauthenticated, "smb_share_access_check", check)

    unauthenticated.run_smb_checks("secret")

    finding = next(finding for finding in results._findings if finding.id == "SMB-004")
    assert len(finding.screenshot_steps) == 2
    dc_step, host_step = finding.screenshot_steps
    assert dc_step.title == "Write-related SMB share permissions " \
        "on both domain controllers and hosts"
    assert host_step.title == ""
    assert "Target: dc-A" in dc_step.output or "Target: dc-B" in dc_step.output
    assert ("+1 more DC" in dc_step.output) is not domain_alias
    if domain_alias:
        assert "Tested aliases: dc-A, example.test" in dc_step.output
        assert finding.evidence_table.rows == [
            ("dc-A", "Writable", "READ, WRITE"),
            ("host-A", "Writable", "READ, WRITE"),
            ("host-B", "Writable", "READ, WRITE"),
        ]
        assert finding.affected_assets == ["dc-A", "host-A", "host-B"]
    assert "Target: host-A" in host_step.output or "Target: host-B" in host_step.output
    assert "+1 more host" in host_step.output
    assert not finding.commentary_excerpts
    assert not finding.technical_details
    assert finding.commentary_note_after_evidence
    for step in (dc_step, host_step):
        assert step.table is None
        assert "Operator account: user" in step.output
        rendered = html._highlight_output(step)
        assert '<mark class="screenshot-proof">Writable</mark>' in rendered
        assert '<mark class="screenshot-proof">READ, WRITE</mark>' in rendered
    report = html.render_html([finding])
    assert 'class="screenshot-card screenshot-card--probe"' in report
    assert 'class="commentary-excerpt"' not in report
    assert '<table class="screenshot-table">' not in report
    assert report.index("<td>READ, WRITE</td>") < report.index("<strong>Note</strong>:")
    results.reset()


@pytest.mark.parametrize(("permissions", "expected"), [
    (("READ", "WRITE"), True),
    (("WRITE (ACL)",), True),
    (("WRITE (SUBDIR)",), True),
    (("READ",), False),
])
def test_share_finding_single_share_or_none(monkeypatch, tmp_path, permissions, expected):
    results.reset()
    output = io.StringIO()
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=200))
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["192.0.2.10"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "smb_configuration_check", lambda *_args, **_kwargs: {
        "host": "192.0.2.10", "signing": "[green]✓ Enabled[/green]",
        "smbv1": "[green]✓ Disabled[/green]", "null_auth": False,
        "anonymous_shares": None, "anonymous_users": None, "anonymous_incomplete": [],
        "configuration_incomplete": ["configuration probe incomplete"],
    })
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", lambda *_args: (
        [{"name": "share", "permissions": permissions}], []
    ))
    unauthenticated.run_smb_checks("secret")
    finding = next((f for f in results._findings if f.id == "SMB-004"), None)
    assert (finding is not None) is expected
    assert "Standard User has write-related SMB share permissions" not in output.getvalue()
    if finding:
        assert "identified one share" in finding.commentary
        assert "Where effective file-write access is available" in finding.commentary
        assert "not necessarily grant direct file-write access" in (
            markdown.format_paragraphs(finding.commentary_note)
        )
        assert finding.evidence_table is not None
        assert finding.evidence_table.rows == [("192.0.2.10", "share", ", ".join(permissions))]
        description = json.integration_finding(finding)["description"]
        for permission in ("WRITE", "WRITE (ACL)", "WRITE (SUBDIR)"):
            assert (f"`{permission}` indicates" in description) == (permission in permissions)
        assert "could not be fully assessed" not in description
        assert results.incomplete_count() > 0
    results.reset()


@pytest.mark.parametrize("incomplete", [False, True])
def test_hidden_default_shares_do_not_imply_no_access(monkeypatch, tmp_path, incomplete):
    results.reset()
    messages = []
    monkeypatch.setattr(unauthenticated, "print_info", messages.append)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain_computers_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "load_domain_computers", lambda: ["host"])
    monkeypatch.setattr(unauthenticated, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(unauthenticated, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(unauthenticated, "smb_configuration_check", lambda *_args, **_kwargs: {
        "host": "host", "signing": "[green]✓ Enabled[/green]", "smbv1": "[green]✓ Disabled[/green]",
        "null_auth": False, "anonymous_shares": None, "anonymous_users": None,
        "anonymous_incomplete": [],
    })
    monkeypatch.setattr(unauthenticated, "smb_share_access_check", lambda *_args: (
        [{"name": "IPC$", "permissions": ("READ",)}], ["incomplete"] if incomplete else []
    ))

    unauthenticated.run_smb_checks("secret")

    assert ("No reportable SMB shares found for the Standard User." in messages) is not incomplete
    assert any("Read-only IPC$ and print$ shares are omitted" in message for message in messages)
    results.reset()
