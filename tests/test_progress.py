import pytest

from ad_kit.checks import coercion, local_admin, nopac
from ad_kit.core import util
from ad_kit.core.exceptions import CheckExecutionError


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


def test_failed_target_is_counted_as_processed(monkeypatch):
    FakeProgress.instances.clear()
    monkeypatch.setattr(util, "Progress", FakeProgress)
    monkeypatch.setattr(nopac, "record_incomplete", lambda *args: None)

    def run_check(name, command, sensitive_values, *, kerberos_dc):
        if command[2] == "dc1":
            raise CheckExecutionError(name, command, returncode=1)
        return "TGT with PAC size 1800\nTGT without PAC size 1800"

    monkeypatch.setattr(nopac, "run_check", run_check)
    results, _ = nopac.nopac_check(["dc1", "dc2"], "user", "password")

    assert [result["status"] for result in results] == ["Unable to assess", "Not vulnerable"]
    tracker = FakeProgress.instances[-1]
    assert (tracker.completed, tracker.total) == (2, 2)


def test_local_admin_uses_one_bulk_command_with_progress(monkeypatch, tmp_path):
    (tmp_path / "domain-computers.txt").write_text("host.example.test\n", encoding="utf-8")
    calls = []
    monkeypatch.setattr(local_admin, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(local_admin, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(
        local_admin, "filter_hosts_without_dns", lambda hosts, *_args: (hosts, [], [])
    )
    monkeypatch.setattr(local_admin, "load_dc_hostnames", lambda: ["DC01.EXAMPLE.TEST"])

    def run(name, command, **kwargs):
        calls.append((name, command, kwargs))
        return "SMB 10.0.0.1 445 DC01 [+] user:*** (Pwn3d!)"

    monkeypatch.setattr(local_admin, "run_check", run)
    result = local_admin.local_admin_check("dc", "example.test", "user", "password")
    assert result["domain_controllers"] == ["DC01"]
    assert len(calls) == 1
    assert calls[0][0] == "local-admin-access"
    assert calls[0][1][2] == str(tmp_path / "local-admin-targets.txt")
    assert calls[0][1][-2:] == ["--dns-server", "dc"]
    assert calls[0][2] == {"nxc_progress": True}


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
        local_admin, "run_check", lambda *args, **_kw: calls.append(args) or ""
    )
    result = local_admin.local_admin_check("192.0.2.1", "example.test", "user", "password")
    assert result["no_dns_hosts"] == ["missing.example.test"]
    assert incomplete == [("Local administrator DNS lookup", "uncertain", "timeout")]
    assert len(calls) == bool(targets)
    if targets:
        assert (tmp_path / "local-admin-targets.txt").read_text().splitlines() == targets
        assert calls[0][1][-2:] == ["--dns-server", "192.0.2.1"]
    assert inventory.read_text(encoding="utf-8") == "host.example.test\nmissing.example.test\n"


@pytest.mark.parametrize(
    ("module", "names", "modules"),
    [
        (
            coercion,
            ["coercion-spooler", "coercion-plus", "coercion-webdav"],
            ["spooler", "coerce_plus", "webdav"],
        ),
    ],
)
def test_query_batches_track_each_command(monkeypatch, tmp_path, module, names, modules):
    FakeProgress.instances.clear()
    monkeypatch.setattr(util, "Progress", FakeProgress)
    calls = []
    monkeypatch.setattr(
        module, "run_check",
        lambda name, command, **kwargs: calls.append((name, command, kwargs)) or "",
    )
    monkeypatch.setattr(coercion, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(coercion, "get_artefacts_dir", lambda: tmp_path)
    coercion.coercion_check("user", "password")

    assert [name for name, _, _ in calls] == names
    assert [command[-1] for _, command, _ in calls] == modules
    assert all(
        kwargs == {"nxc_progress": True}
        for _, _, kwargs in calls
    )
    tracker = FakeProgress.instances[-1]
    assert (tracker.completed, tracker.total) == (len(names), len(names))
