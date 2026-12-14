import pytest

from ad_kit.checks import coercion, local_admin, nopac
from ad_kit.core import util


class FakeProgress:
    instances = []

    def __init__(self, *columns, **kwargs):
        self.total = None
        self.completed = 0
        self.closed = False
        self.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def add_task(self, description, total):
        self.total = total
        return 0

    def advance(self, task):
        self.completed += 1


def test_progress_tracks_completed_items_and_cleans_up(monkeypatch):
    FakeProgress.instances.clear()
    monkeypatch.setattr(util, "Progress", FakeProgress)

    items = util.track_items(["a", "b"], "Targets")
    assert next(items) == "a"
    tracker = FakeProgress.instances[-1]
    assert (tracker.completed, tracker.total) == (0, 2)
    assert next(items) == "b"
    assert tracker.completed == 1
    assert list(items) == []
    assert tracker.completed == 2
    assert tracker.closed


def test_progress_does_not_mark_interrupted_item_complete(monkeypatch):
    FakeProgress.instances.clear()
    monkeypatch.setattr(util, "Progress", FakeProgress)

    items = util.track_items(["a", "b"], "Targets")
    assert next(items) == "a"
    tracker = FakeProgress.instances[-1]
    items.close()
    assert tracker.completed == 0
    assert tracker.closed


def test_progress_skips_empty_sequences(monkeypatch):
    FakeProgress.instances.clear()
    monkeypatch.setattr(util, "Progress", FakeProgress)

    assert list(util.track_items([], "Targets")) == []
    assert not FakeProgress.instances


def test_failed_target_is_counted_as_processed(monkeypatch, tmp_path):
    FakeProgress.instances.clear()
    monkeypatch.setattr(util, "Progress", FakeProgress)
    monkeypatch.setattr(nopac, "record_incomplete", lambda *args, **_kwargs: None)
    monkeypatch.setattr(nopac, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(nopac, "append_captured_evidence", lambda *_args: None)

    def get_tgt(client_name, password, domain, lmhash, nthash, kdcHost=None, requestPAC=True):
        if kdcHost == "dc1":
            raise OSError("KDC unavailable")
        return (b"\x00" * 1800, None, b"", b"")

    monkeypatch.setattr(nopac, "getKerberosTGT", get_tgt)
    results, _ = nopac.nopac_check(["dc1", "dc2"], "user", "password", "example.test")

    assert [result["status"] for result in results] == ["Unable to assess", "Not vulnerable"]
    tracker = FakeProgress.instances[-1]
    assert (tracker.completed, tracker.total) == (2, 2)


def test_local_admin_detects_dc_admin_access_via_smb(monkeypatch, tmp_path):
    (tmp_path / "domain-computers.txt").write_text("DC01.EXAMPLE.TEST\n", encoding="utf-8")
    monkeypatch.setattr(local_admin, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(local_admin, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(
        local_admin, "filter_hosts_without_dns", lambda hosts, *_args: (hosts, [], [])
    )
    monkeypatch.setattr(local_admin, "load_dc_hostnames", lambda: ["DC01.EXAMPLE.TEST"])
    monkeypatch.setattr(local_admin, "_resolve_host", lambda host, *_args: "10.0.0.1")

    opened = []

    class Connection:
        def login(self, user, password, domain):
            opened.append(("login", user, password, domain))

        def isGuestSession(self):
            return False

        def connectTree(self, share):
            opened.append(("connectTree", share))
            return 1

        def close(self):
            opened.append(("close",))

    def connect(host, address, timeout):
        opened.append(("connect", host, address))
        return Connection()

    monkeypatch.setattr(local_admin, "SMBConnection", connect)
    result = local_admin.local_admin_check("dc", "example.test", "user", "password")
    assert result["domain_controllers"] == ["DC01.EXAMPLE.TEST"]
    assert result["hosts"] == []
    assert opened == [
        ("connect", "DC01.EXAMPLE.TEST", "10.0.0.1"),
        ("login", "user", "password", "example.test"),
        ("connectTree", "ADMIN$"),
        ("close",),
    ]


def test_probe_local_admin_classifies_login_and_admin_denial(monkeypatch):
    from impacket import nt_errors
    from impacket.smbconnection import SessionError

    monkeypatch.setattr(local_admin, "_resolve_host", lambda *_args: "10.0.0.1")
    current = {}

    class Connection:
        def login(self, user, password, domain):
            if current.get("login_error") is not None:
                raise SessionError(current["login_error"])

        def isGuestSession(self):
            return current.get("guest", False)

        def connectTree(self, share):
            if current.get("admin_error") is not None:
                raise SessionError(current["admin_error"])
            return 1

        def close(self):
            pass

    monkeypatch.setattr(local_admin, "SMBConnection", lambda *a, **k: Connection())

    current["login_error"] = nt_errors.STATUS_ACCOUNT_DISABLED
    status, lines = local_admin._probe_local_admin("h", "dc", "d", "u", "p")
    assert status == "error" and any("login failed" in line for line in lines)

    current.clear()
    current["admin_error"] = nt_errors.STATUS_ACCESS_DENIED
    status, lines = local_admin._probe_local_admin("h", "dc", "d", "u", "p")
    assert status == "not-admin" and any("share connection denied" in line for line in lines)

    current.clear()
    current["guest"] = True
    status, lines = local_admin._probe_local_admin("h", "dc", "d", "u", "p")
    assert status == "error" and any("Guest session" in line for line in lines)


def test_probe_local_admin_treats_dns_and_netbios_errors_as_incomplete(monkeypatch):
    import dns.resolver

    def fail_dns(*_args):
        raise dns.resolver.LifetimeTimeout("timeout")

    monkeypatch.setattr(local_admin, "_resolve_host", fail_dns)
    status, lines = local_admin._probe_local_admin("h", "dc", "d", "u", "p")
    assert status == "error" and any("probe failed" in line for line in lines)

    monkeypatch.setattr(local_admin, "_resolve_host", lambda *_args: "10.0.0.1")

    def fail_netbios(*_args, **_kwargs):
        raise local_admin.NetBIOSError("unreachable")

    monkeypatch.setattr(local_admin, "SMBConnection", fail_netbios)
    status, lines = local_admin._probe_local_admin("h", "dc", "d", "u", "p")
    assert status == "error" and any("probe failed" in line for line in lines)


def test_probe_local_admin_handles_impacket_no_answer(monkeypatch):
    monkeypatch.setattr(local_admin, "_resolve_host", lambda *_args: "10.0.0.1")

    def no_answer(*_args, **_kwargs):
        raise Exception("No answer!")

    monkeypatch.setattr(local_admin, "SMBConnection", no_answer)
    status, lines = local_admin._probe_local_admin("h", "dc", "d", "u", "secret")

    assert status == "error"
    assert lines[-1] == "Error: SMB probe failed (OSError): SMB connection failed: No answer!"


def test_export_computers_raises_on_invalid_account(monkeypatch, tmp_path):
    monkeypatch.setattr(local_admin, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        local_admin, "authenticated_ldap_search",
        lambda *_args, **_kwargs: ([object()], ""),
    )

    monkeypatch.setattr(local_admin, "ldap_attributes", lambda _entry: {})
    with pytest.raises(ValueError):
        local_admin._export_computers("dc", "example.test", "user", "pw")

    monkeypatch.setattr(
        local_admin, "ldap_attributes",
        lambda _entry: {"samaccountname": [b"NODOLLARSIGN"]},
    )
    with pytest.raises(ValueError):
        local_admin._export_computers("dc", "example.test", "user", "pw")


def test_local_admin_treats_denied_access_as_not_admin(monkeypatch, tmp_path):
    (tmp_path / "domain-computers.txt").write_text("host.example.test\n", encoding="utf-8")
    incomplete = []
    monkeypatch.setattr(local_admin, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(local_admin, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(local_admin, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(
        local_admin, "filter_hosts_without_dns", lambda hosts, *_args: (hosts, [], [])
    )
    monkeypatch.setattr(
        local_admin, "record_incomplete", lambda *args, **_kw: incomplete.append(args)
    )
    monkeypatch.setattr(
        local_admin, "_probe_local_admin",
        lambda host, *_args: ("not-admin", ["Result: ADMIN$ denied"]),
    )
    result = local_admin.local_admin_check("dc", "example.test", "user", "pw")
    assert result["hosts"] == [] and result["domain_controllers"] == []
    assert incomplete == []


@pytest.mark.parametrize("targets", [["host.example.test", "uncertain.example.test"], []])
def test_local_admin_filters_targets_and_records_dns_errors(monkeypatch, tmp_path, targets):
    inventory = tmp_path / "domain-computers.txt"
    inventory.write_text("host.example.test\nmissing.example.test\n", encoding="utf-8")
    calls = []
    incomplete = []
    monkeypatch.setattr(local_admin, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(local_admin, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(local_admin, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(
        local_admin, "filter_hosts_without_dns",
        lambda *_args: (targets, ["missing.example.test"], [("uncertain", "timeout")]),
    )
    monkeypatch.setattr(
        local_admin, "record_incomplete", lambda *args, **_kw: incomplete.append(args)
    )
    monkeypatch.setattr(
        local_admin,
        "_probe_local_admin",
        lambda host, *_args: calls.append(host) or ("admin", ["Target: " + host]),
    )
    result = local_admin.local_admin_check("192.0.2.1", "example.test", "user", "password")
    assert result["no_dns_hosts"] == ["missing.example.test"]
    assert incomplete == [("Local administrator DNS lookup", "uncertain", "timeout")]
    assert sorted(calls) == sorted(targets)
    assert inventory.read_text(encoding="utf-8") == "host.example.test\nmissing.example.test\n"


def test_coercion_runs_only_coerce_plus(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        coercion, "run_check",
        lambda name, command, **kwargs: calls.append((name, command, kwargs))
        or "SMB 192.0.2.1 445 DC1 VULNERABLE, PrinterBug",
    )
    monkeypatch.setattr(coercion, "get_artefacts_dir", lambda: tmp_path)
    result = coercion.coercion_check("user", "password", "192.0.2.1")

    assert calls == [(
        "coercion-plus",
        [
            "nxc", "smb", str(tmp_path / "dc-hostnames.txt"), "-u", "user", "-p", "password",
            "--dns-server", "192.0.2.1", "-M", "coerce_plus",
        ],
        {"nxc_progress": True},
    )]
    assert result == {"coercion_dcs": {"DC1": ["PrinterBug"]}}
