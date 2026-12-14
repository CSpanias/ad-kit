import threading
from contextlib import nullcontext
from contextvars import copy_context

import dns.exception
import dns.resolver
import pytest
from impacket.ldap.ldap import LDAPSearchError, LDAPSessionError
from impacket.ldap.ldapasn1 import SearchResultEntry

from ad_kit.checks import ldap
from ad_kit.commands.checks import unauthenticated
from ad_kit.core import util
from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    capture_check_evidence,
    format_check_evidence,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.findings import load_finding
from ad_kit.reporting.html import render_html, screenshot_card_image_pages
from ad_kit.reporting.markdown import format_finding_sections, format_paragraphs

UNKNOWN = "[yellow]⚠ Unknown[/yellow]"


def entry(name):
    row = SearchResultEntry()
    row["objectName"] = f"CN={name},DC=example,DC=test"
    attribute = row["attributes"].getComponentType().clone()
    attribute["type"] = "sAMAccountName"
    attribute["vals"].setComponentByPosition(0, name.encode())
    row["attributes"].setComponentByPosition(0, attribute)
    return row


class Connection:
    def __init__(self, *, bind_error=None, search_error=None, rows=()):
        self.bind_error = bind_error
        self.search_error = search_error
        self.rows = rows
        self.channel_binding_value = b"0123456789abcdef"
        self.closed = False

    def login(self, **kwargs):
        self.login_args = kwargs
        if self.bind_error:
            raise self.bind_error

    def search(self, **kwargs):
        self.search_args = kwargs
        if self.search_error:
            raise self.search_error
        return self.rows

    def close(self):
        self.closed = True


def test_authenticated_search_reuses_and_closes_only_compatible_sessions(monkeypatch, tmp_path):
    connections = []
    def connect(*_args, **_kwargs):
        connection = Connection(rows=[entry("alice")])
        connections.append(connection)
        return connection
    monkeypatch.setattr(ldap, "LDAPConnection", connect)
    monkeypatch.setattr(ldap, "_SIDLDAPConnection", connect)
    verified = []
    monkeypatch.setattr(
        ldap, "verify_ldap_identity",
        lambda connection, username: verified.append(connection) or f"u:EXAMPLE\\{username}",
    )
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    def search(dc="dc", user="alice", password="pw", **kwargs):
        return ldap.authenticated_ldap_search(
            "search", dc, "example.test", user, password, "(objectClass=*)", ["sAMAccountName"],
            **kwargs,
        )
    with ldap.ldap_connection_scope():
        search()
        search()
        assert len(connections) == 1
        assert not connections[0].closed
        search(dc="other")
        search(user="bob")
        search(password="different")
        search(binary_sid_filter=True)
        assert len(connections) == len(verified) == 5
    assert all(connection.closed for connection in connections)
    search()
    assert len(connections) == 6 and connections[-1].closed


def test_failed_cached_search_is_invalidated_and_scope_closes_on_exception(monkeypatch, tmp_path):
    connections = []
    def connect(*_args, **_kwargs):
        connection = Connection()
        connections.append(connection)
        return connection
    monkeypatch.setattr(ldap, "LDAPConnection", connect)
    monkeypatch.setattr(ldap, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\alice")
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    def search():
        ldap.authenticated_ldap_search(
            "search", "dc", "example.test", "alice", "pw", "(objectClass=*)", []
        )
    with pytest.raises(RuntimeError):
        with ldap.ldap_connection_scope():
            search()
            connections[0].search_error = OSError("disconnected")
            with pytest.raises(CheckExecutionError):
                search()
            assert connections[0].closed
            search()
            raise RuntimeError("interrupted workflow")
    assert len(connections) == 2 and connections[1].closed


def test_scoped_connections_are_not_shared_between_threads(monkeypatch, tmp_path):
    connections = []
    barrier = threading.Barrier(2)
    def connect(*_args, **_kwargs):
        connection = Connection()
        connections.append(connection)
        return connection
    monkeypatch.setattr(ldap, "LDAPConnection", connect)
    monkeypatch.setattr(ldap, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\alice")
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    def worker(name):
        ldap.authenticated_ldap_search(
            name, "dc", "example.test", "alice", "pw", "(objectClass=*)", []
        )
        barrier.wait(timeout=5)
        ldap.authenticated_ldap_search(
            name, "dc", "example.test", "alice", "pw", "(objectClass=*)", []
        )
    with ldap.ldap_connection_scope():
        threads = [
            threading.Thread(target=copy_context().run, args=(worker, f"worker-{index}"))
            for index in range(2)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert all(not thread.is_alive() for thread in threads)
        assert len(connections) == 2
    assert all(connection.closed for connection in connections)


@pytest.mark.parametrize(("error", "identity", "expected"), [
    (None, "u:EXAMPLE\\alice", "valid"),
    (LDAPSessionError(errorString="invalidCredentials: data 52e"), None, "invalid"),
    (LDAPSessionError(errorString="invalidCredentials: data 775"), None, "locked"),
    (LDAPSessionError(errorString="unavailable"), None, "unknown"),
    (OSError("connection failed"), None, "unknown"),
    (None, None, "unknown"),
])
def test_credential_validation_verifies_identity_and_redacts(
    monkeypatch, tmp_path, error, identity, expected
):
    connection = Connection(bind_error=error)
    monkeypatch.setattr(ldap, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)

    def verify(*_args):
        if identity is None:
            raise ValueError("LDAP did not confirm identity; secret-password")
        return identity

    monkeypatch.setattr(ldap, "verify_ldap_identity", verify)
    assert ldap.validate_ldap_credentials(
        "dc", "example.test", "alice", "secret-password"
    ) == expected
    assert connection.closed
    evidence = (tmp_path / "credential-validation.txt").read_text(encoding="utf-8")
    assert "secret-password" not in evidence
    assert f"Result: {expected}" in evidence


def _sid_entry(dn, sid):
    row = SearchResultEntry()
    row["objectName"] = dn
    attribute = row["attributes"].getComponentType().clone()
    attribute["type"] = "objectSid"
    attribute["vals"].setComponentByPosition(0, ldap._sid_bytes(sid))
    row["attributes"].setComponentByPosition(0, attribute)
    return row


def test_sid_filters_encode_binary_assertions_without_utf8_corruption():
    sid = "S-1-5-21-255-512-4294967295-500"
    connection = ldap._SIDLDAPConnection.__new__(ldap._SIDLDAPConnection)
    parsed = connection._parseFilter(f"(|(objectSid={sid})(objectSid=S-1-5-32-544))")
    values = [child["equalityMatch"]["assertionValue"].asOctets() for child in parsed["or"]]
    assert values[0] == bytes.fromhex("010500000000000515000000ff00000000020000fffffffff4010000")
    assert values[1] == bytes.fromhex("01020000000000052000000020020000")
    assert ldap._sid_text(values[0]) == sid


def test_domain_and_trustee_sid_queries_validate_results(monkeypatch):
    domain = "S-1-5-21-4294967295-128-256"
    first, second = f"{domain}-500", f"{domain}-501"
    responses = iter([
        [_sid_entry("DC=example,DC=test", domain)],
        [_sid_entry("CN=Administrator,DC=example,DC=test", first)],
    ])
    calls = []

    def search(*args, **kwargs):
        calls.append((args, kwargs))
        return next(responses), "dc"

    monkeypatch.setattr(ldap, "authenticated_ldap_search", search)
    assert ldap.domain_sid("domain", "dc", "example.test", "user", "pw") == domain
    result = ldap.sid_entries(
        "status", "dc", "example.test", "user", "pw", [first, second], ["userAccountControl"]
    )
    assert list(result) == [first]
    assert calls[0][0][5] == "(distinguishedName=DC=example,DC=test)"
    assert calls[1][1] == {"binary_sid_filter": True}
    assert f"(objectSid={first})" in calls[1][0][5]


@pytest.mark.parametrize(("dn", "sid"), [
    ("DC=other,DC=test", "S-1-5-21-1-2-3"),
    ("DC=example,DC=test", "S-1-5-32-544"),
])
def test_domain_sid_rejects_wrong_domain_or_non_domain_sid(monkeypatch, dn, sid):
    row = _sid_entry(dn, sid)
    monkeypatch.setattr(ldap, "authenticated_ldap_search", lambda *_args, **_kwargs: ([row], "dc"))
    with pytest.raises(CheckExecutionError):
        ldap.domain_sid("domain", "dc", "example.test", "user", "pw")


@pytest.mark.parametrize("kind", ["unexpected", "duplicate", "malformed"])
def test_sid_search_rejects_unverifiable_results(monkeypatch, kind):
    requested = "S-1-5-21-1-2-3-500"
    row = _sid_entry("CN=user,DC=example,DC=test", requested)
    if kind == "unexpected":
        rows = [_sid_entry("CN=user,DC=example,DC=test", "S-1-5-21-1-2-3-501")]
    elif kind == "duplicate":
        rows = [row, row]
    else:
        row["attributes"][0]["vals"].setComponentByPosition(0, b"\x01\x05")
        rows = [row]
    monkeypatch.setattr(ldap, "authenticated_ldap_search", lambda *_args, **_kwargs: (rows, "dc"))
    with pytest.raises(CheckExecutionError):
        ldap.sid_entries("status", "dc", "example.test", "user", "pw", [requested], [])


def test_sid_lookup_uses_authenticated_paged_search_and_redacts_errors(monkeypatch, tmp_path):
    connection = Connection(search_error=LDAPSearchError(errorString="failed secret-password"))
    monkeypatch.setattr(ldap, "_SIDLDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(ldap, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\user")
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError) as error:
        ldap.sid_entries(
            "status", "dc", "example.test", "user", "secret-password",
            ["S-1-5-21-255-512-65535-500"], ["userAccountControl"],
        )
    assert connection.closed
    assert len(connection.search_args["searchControls"]) == 2
    assert "secret-password" not in str(error.value)
    assert "secret-password" not in (tmp_path / "status.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize(("first", "second", "expected"), [
    ("cbt-rejected", None, "Always"),
    ("success", "cbt-rejected", "When Supported"),
    ("invalid-credentials", "cbt-rejected", "When Supported"),
    ("success", "success", "[red]✗ Not Enforced[/red]"),
    ("invalid-credentials", "invalid-credentials", "[red]✗ Not Enforced[/red]"),
    ("success", "invalid-credentials", UNKNOWN),
    ("invalid-credentials", "success", UNKNOWN),
    ("success", "unknown", UNKNOWN),
    ("unknown", None, UNKNOWN),
])
def test_channel_binding_interprets_both_probe_responses(monkeypatch, first, second, expected):
    calls = []

    def bind(host, domain, base_dn, username, password, *, address, invalid):
        assert address == "192.0.2.10"
        calls.append((username, password, invalid))
        return (second if invalid else first), "server response"

    monkeypatch.setattr(ldap, "_cbt_bind", bind)
    status, evidence = ldap._channel_binding(
        "dc", "example.test", "DC=example,DC=test", address="192.0.2.10"
    )

    assert status == expected
    assert len(calls) == (1 if second is None else 2)
    if len(calls) == 2:
        assert calls[0][:2] == calls[1][:2]
        assert [call[2] for call in calls] == [False, True]
    assert calls[0][1] not in "\n".join(evidence)


@pytest.mark.parametrize(("message", "expected"), [
    ("invalidCredentials: data 80090346", "cbt-rejected"),
    ("invalidCredentials: data 80090346, v4563\x00", "cbt-rejected"),
    ("invalidCredentials: data 52e", "invalid-credentials"),
    ("invalidCredentials: data 52e, v4563\x00", "invalid-credentials"),
    ("invalidCredentials: data 533", "unknown"),
])
def test_cbt_bind_classifies_ldap_errors_and_closes(monkeypatch, message, expected):
    connection = Connection(bind_error=LDAPSessionError(errorString=message))
    monkeypatch.setattr(ldap, "_connect", lambda *_args, **_kwargs: connection)

    status, response = ldap._cbt_bind(
        "dc", "example.test", "DC=example,DC=test", "test-user", "test-password",
        address="192.0.2.10", invalid=True,
    )

    assert status == expected
    assert message.rstrip("\x00") in response
    assert "\x00" not in response
    if message.endswith("\x00"):
        assert response.endswith(r"\x00")
    assert connection.channel_binding_value == b"1123456789abcdef"
    assert connection.closed


def test_cbt_tls_failure_is_unknown(monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("TLS unavailable")

    monkeypatch.setattr(ldap, "_connect", fail)
    status, response = ldap._cbt_bind(
        "dc", "example.test", "DC=example,DC=test", "user", "password",
        address="192.0.2.10", invalid=False,
    )
    assert status == "unknown"
    assert "TLS unavailable" in response


@pytest.mark.parametrize(("rows", "error", "expected", "count", "incomplete"), [
    ([entry("alice"), entry("bob")], None, "[red]✗ Permitted[/red]", 2, False),
    ([], None, "[green]✓ Disabled[/green]", 0, False),
    ([], LDAPSearchError(errorString="operationsError: a successful bind must be completed"),
     "[green]✓ Disabled[/green]", None, False),
    ([], LDAPSearchError(errorString="operationsError: other failure"), UNKNOWN, None, True),
])
def test_user_search_uses_empty_sasl_bind_and_records_actual_results(
    monkeypatch, tmp_path, rows, error, expected, count, incomplete
):
    signing = Connection()
    users = Connection(search_error=error, rows=rows)
    calls = []

    def connect(host, base_dn, *, address, tls=False, signing=False):
        calls.append((host, base_dn, address, tls, signing))
        return users if signing else signing_connection

    signing_connection = signing
    monkeypatch.setattr(ldap, "_connect", connect)
    monkeypatch.setattr(ldap, "_resolve_host", lambda *_args: "192.0.2.10")
    monkeypatch.setattr(
        ldap, "_channel_binding", lambda *_args, **_kwargs: ("Always", ["CBT response"])
    )
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    result, failures, evidence = ldap._check_controller(
        "dc.example.test", "example.test", "192.0.2.1"
    )

    assert result["anonymous_bind"] == expected
    assert result["anonymous_users"] == count
    assert bool(failures) is incomplete
    assert users.login_args == {"domain": "example.test"}
    assert users.search_args["searchFilter"] == "(sAMAccountType=805306368)"
    assert users.search_args["attributes"] == [
        "sAMAccountName", "description", "badPwdCount", "pwdLastSet"
    ]
    assert calls == [
        ("dc.example.test", "DC=example,DC=test", "192.0.2.10", False, False),
        ("dc.example.test", "DC=example,DC=test", "192.0.2.10", False, True),
    ]
    assert signing.closed and users.closed
    output = evidence[1].stdout
    assert evidence[1].command == []
    assert format_check_evidence(evidence[1]) == output
    assert "Bind: NTLM/SASL with empty username and password" in output
    assert output + "\n" == (tmp_path / "ldap-anonymous-users-dc.example.test.txt").read_text(
        encoding="utf-8"
    )
    if rows:
        assert "\n  alice\n  bob" in output
        assert "2 user entries returned" in output


def test_anonymous_ldap_evidence_escapes_control_characters(monkeypatch, tmp_path):
    signing_connection = Connection()
    users = Connection(rows=[entry("élise\n\x1b\\")])
    monkeypatch.setattr(
        ldap, "_connect",
        lambda *_args, signing=False, **_kwargs: users if signing else signing_connection,
    )
    monkeypatch.setattr(ldap, "_resolve_host", lambda *_args: "192.0.2.10")
    monkeypatch.setattr(
        ldap, "_channel_binding", lambda *_args, **_kwargs: ("Always", ["CBT response"])
    )
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)

    _, _, evidence = ldap._check_controller("dc.example.test", "example.test", "192.0.2.1")

    assert "\n  élise\\n\\x1b\\\\\n" in evidence[1].stdout + "\n"


def test_failed_bind_cannot_be_reported_as_disabled(monkeypatch, tmp_path):
    signing = Connection(bind_error=LDAPSessionError(errorString="strongerAuthRequired"))
    users = Connection(bind_error=LDAPSessionError(errorString="invalidCredentials"))
    monkeypatch.setattr(
        ldap, "_connect", lambda *_args, **kwargs: users if kwargs.get("signing") else signing
    )
    monkeypatch.setattr(ldap, "_resolve_host", lambda *_args: "192.0.2.10")
    monkeypatch.setattr(
        ldap, "_channel_binding", lambda *_args, **_kwargs: (UNKNOWN, ["TLS failure"])
    )
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)

    result, incomplete, _ = ldap._check_controller("dc", "example.test", "192.0.2.1")
    assert result["signing"] == "Enforced"
    assert result["channel_binding"] == UNKNOWN
    assert result["anonymous_bind"] == UNKNOWN
    assert {item[0] for item in incomplete} == {
        "LDAP channel binding", "LDAP anonymous user enumeration"
    }
    assert signing.closed and users.closed


@pytest.mark.parametrize(("policy", "expected"), [
    ("Never", "[red]✗ Not Enforced[/red]"),
    ("When Supported", "When Supported"),
    ("Always", "Always"),
])
def test_controller_combines_direct_probes_and_evidence(monkeypatch, tmp_path, policy, expected):
    connections = []

    class ProbeConnection(Connection):
        def __init__(self, tls, signing):
            super().__init__(rows=[entry("alice")])
            self.tls = tls
            self.signing = signing

        def login(self, **kwargs):
            self.login_args = kwargs
            if self.tls and (
                policy == "Always"
                or (policy == "When Supported" and self.channel_binding_value is not None)
            ):
                raise LDAPSessionError(errorString="invalidCredentials: data 80090346")

    def connect(_host, _base_dn, *, address, tls=False, signing=False):
        assert address == "192.0.2.10"
        connection = ProbeConnection(tls, signing)
        connections.append(connection)
        return connection

    monkeypatch.setattr(ldap, "_connect", connect)
    monkeypatch.setattr(ldap, "_resolve_host", lambda *_args: "192.0.2.10")
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    result, incomplete, evidence = ldap._check_controller("dc", "example.test", "192.0.2.1")

    assert result["signing"] == "[red]✗ Not Required[/red]"
    assert result["channel_binding"] == expected
    assert result["anonymous_bind"] == "[red]✗ Permitted[/red]"
    assert result["anonymous_users"] == 1
    assert not incomplete
    assert all(connection.closed for connection in connections)
    assert "\n  alice" in evidence[1].stdout
    assert "Channel binding result: " + policy in evidence[0].stdout
    for connection in connections:
        if connection.tls:
            assert connection.login_args["password"] not in evidence[0].stdout


@pytest.mark.parametrize(("count", "noun", "count_word"), [
    (1, "Domain Controller (DC)", "one"),
    (2, "Domain Controllers (DCs)", "two"),
    (10, "Domain Controllers (DCs)", "10"),
])
def test_ldap_findings_describe_methods_and_counted_results(monkeypatch, count, noun, count_word):
    hosts = [f"DC{i}" for i in range(count)]
    monkeypatch.setattr(
        ldap, "require_session", lambda: {"domain": "example.test", "dc_ip": "192.0.2.1"}
    )
    monkeypatch.setattr(ldap, "load_dc_hostnames", lambda: hosts)
    monkeypatch.setattr(ldap, "record_incomplete", lambda *_args: None)
    monkeypatch.setattr(ldap, "_check_controller", lambda host, _domain, _dns_server: ({
        "dc_hostname": host,
        "signing": "[red]✗ Not Required[/red]",
        "channel_binding": "[red]✗ Not Enforced[/red]",
        "anonymous_bind": "[red]✗ Permitted[/red]",
        "anonymous_users": 2,
    }, [], []))
    _, findings = ldap.ldap_check()
    by_id = {finding.id: finding for finding in findings}
    abbreviation = "DC" if count == 1 else "DCs"
    assert f"{count_word} {abbreviation} accepted these unsigned binds" in format_paragraphs(
        by_id["LDAP-001"].commentary
    )
    assert f"{count_word} {abbreviation} returned responses consistent" in format_paragraphs(
        by_id["LDAP-002"].commentary
    )
    assert (
        f"{count_word} {noun} permitted anonymous LDAP binds and returned user accounts, "
        "confirming that anonymous access extended to user enumeration."
    ) in (
        format_paragraphs(by_id["LDAP-003"].commentary)
    )
    for finding in findings:
        report = render_html([finding])
        assert "The following assets were identified" not in report
        assert "The following assets were identified" not in format_finding_sections(
            finding
        )["Commentary"]
    for finding in findings:
        assert "Lightweight Directory Access Protocol (LDAP)" in finding.commentary
        assert "Lightweight Directory Access Protocol (LDAP)" in finding.remediation
        remediation = format_finding_sections(finding)["Remediation"]
        assert "\n- " in remediation and "### References" in remediation
        assert len(finding.affected_assets) == count
    for finding_id in ("LDAP-002", "LDAP-003"):
        assert by_id[finding_id].commentary.strip().startswith(
            "Lightweight Directory Access Protocol (LDAP) is used"
        )
    assert "does not establish that all LDAP traffic was unsigned" in format_paragraphs(
        by_id["LDAP-001"].commentary_note
    )
    for finding_id in ("LDAP-001", "LDAP-002"):
        paragraphs = by_id[finding_id].commentary.strip().split("\n\n")
        context = paragraphs[0] if finding_id == "LDAP-002" else paragraphs[1]
        assert "domain controller (DC)" in format_paragraphs(context)
        assert "domain controller" not in paragraphs[-1].casefold()
    assert "NT LAN Manager (NTLM)" in format_paragraphs(by_id["LDAP-002"].commentary)
    signing_remediation = format_paragraphs(by_id["LDAP-001"].remediation)
    assert "affected domain controllers (DCs)" in signing_remediation
    assert "- Configure DCs to require LDAP signing" in signing_remediation
    assert "Signing does not encrypt" not in by_id["LDAP-001"].commentary
    for finding_id in ("LDAP-001", "LDAP-002"):
        assert "or privilege escalation." in format_paragraphs(by_id[finding_id].commentary)
    remediation = format_paragraphs(by_id["LDAP-002"].remediation)
    assert "affected domain controllers (DCs)" in remediation
    assert "- Configure the DC channel binding policy" in remediation
    assert not by_id["LDAP-003"].commentary_note
    assert "`When Supported` only as an interim measure" in by_id["LDAP-002"].remediation
    assert "These searches were read-only:" not in render_html(findings)


def test_ldap_parallel_controllers_keep_evidence_and_incomplete_results(monkeypatch):
    barrier = threading.Barrier(2)
    incomplete = []
    monkeypatch.setattr(
        ldap, "require_session", lambda: {"domain": "example.test", "dc_ip": "192.0.2.1"}
    )
    monkeypatch.setattr(ldap, "load_dc_hostnames", lambda: ["DC1", "DC2", "dc1."])
    monkeypatch.setattr(ldap, "record_incomplete", lambda *args: incomplete.append(args))

    def check(host, domain, dns_server):
        assert domain == "example.test"
        assert dns_server == "192.0.2.1"
        barrier.wait(timeout=5)
        return ({
            "dc_hostname": host,
            "signing": UNKNOWN if host == "DC2" else "[red]✗ Not Required[/red]",
            "channel_binding": "Always",
            "anonymous_bind": UNKNOWN,
            "anonymous_users": None,
        }, [("LDAP signing", "connection failed")] if host == "DC2" else [],
            [CheckEvidence(f"ldap-{host}", [], host, "")])

    monkeypatch.setattr(ldap, "_check_controller", check)
    with util.check_workers(2), capture_check_evidence() as evidence:
        results, findings = ldap.ldap_check()
    assert [item["dc_hostname"] for item in results] == ["DC1", "DC2"]
    assert findings[0].affected_assets == ["DC1"]
    assert [record.name for record in evidence] == ["ldap-DC1", "ldap-DC2"]
    assert incomplete == [("LDAP signing", "DC2", "connection failed")]


def test_ldap_uses_dc_dns_for_all_probes_and_isolates_failed_lookups(monkeypatch, tmp_path):
    lookups = []
    connections = []
    incomplete = []

    class Resolver:
        def __init__(self, *, configure):
            assert configure is False
            self.nameservers = []

        def resolve(self, name, record_type, *, search):
            lookups.append((self.nameservers, name, record_type, search))
            if name == "dc2.example.test":
                raise dns.exception.Timeout("DNS unavailable")
            return [type("Answer", (), {"address": "192.0.2.10"})()]

    def connect(url, *, baseDN, dstIp, signing):
        connections.append((url, baseDN, dstIp, signing))
        return Connection()

    monkeypatch.setattr(dns.resolver, "Resolver", Resolver)
    monkeypatch.setattr(ldap, "LDAPConnection", connect)
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(
        ldap, "require_session", lambda: {"domain": "example.test", "dc_ip": "192.0.2.1"}
    )
    monkeypatch.setattr(
        ldap, "load_dc_hostnames", lambda: ["dc1.example.test", "dc2.example.test"]
    )
    monkeypatch.setattr(ldap, "record_incomplete", lambda *args: incomplete.append(args))

    with util.check_workers(1), capture_check_evidence() as evidence:
        results, findings = ldap.ldap_check()

    assert lookups == [
        (["192.0.2.1"], "dc1.example.test", "A", False),
        (["192.0.2.1"], "dc2.example.test", "A", False),
    ]
    assert connections == [
        ("ldap://dc1.example.test", "DC=example,DC=test", "192.0.2.10", False),
        ("ldaps://dc1.example.test", "DC=example,DC=test", "192.0.2.10", False),
        ("ldaps://dc1.example.test", "DC=example,DC=test", "192.0.2.10", False),
        ("ldap://dc1.example.test", "DC=example,DC=test", "192.0.2.10", True),
    ]
    assert results[1]["signing"] == results[1]["channel_binding"] == UNKNOWN
    assert results[1]["anonymous_users"] is None
    assert all("dc2.example.test" not in finding.affected_assets for finding in findings)
    assert incomplete[0][0:2] == ("LDAP DNS lookup", "dc2.example.test")
    assert "DNS unavailable" in incomplete[0][2]
    assert any("DNS resolution failed" in item.stdout for item in evidence)


@pytest.mark.parametrize("dc_ip", [None, "", "not-an-ip"])
def test_ldap_requires_valid_dns_server_ip(monkeypatch, dc_ip):
    monkeypatch.setattr(ldap, "require_session", lambda: {"domain": "example.test", "dc_ip": dc_ip})
    with pytest.raises(ValueError, match="Domain Controller IP"):
        ldap.ldap_check()


@pytest.mark.parametrize("count", [1, 2, 7])
@pytest.mark.parametrize(("finding_id", "proof"), [
    ("LDAP-001", "Response: bind succeeded"),
    ("LDAP-002", "Channel binding result: Never"),
])
def test_ldap_screenshot_shows_one_controller_and_count(monkeypatch, count, finding_id, proof):
    hosts = [f"DC{i}.example.test" for i in range(count)]
    finding = load_finding("ldap", finding_id)
    finding.affected_assets.extend(hosts)
    evidence = [
        CheckEvidence(
            f"ldap-{host}", [],
            f"Target: {host}\nLDAP signing: unsigned NTLM/SASL bind with empty username "
            "and password\nResponse: bind succeeded\n"
            "Channel binding: LDAPS NTLM bind with test identity test-user and no CBT\n"
            "Response: LDAPSessionError: invalidCredentials: data 52e\n"
            "Channel binding: repeat with an invalid CBT\n"
            "Response: LDAPSessionError: invalidCredentials: data 52e\n"
            "Channel binding result: Never",
            "",
        )
        for host in hosts
    ]

    def check():
        append_captured_evidence(evidence)
        return [], [finding]

    monkeypatch.setattr(unauthenticated, "ldap_check", check)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    unauthenticated.run_ldap_checks()

    assert finding.affected_assets == hosts
    assert len(finding.screenshot_steps) == 1
    commentary = format_finding_sections(finding)["Commentary"]
    step = finding.screenshot_steps[0]
    output = step.output
    assert not finding.technical_details
    if finding_id == "LDAP-001":
        introduction = "A sample of the captured LDAP probe results was:"
        assert f"\n\n{introduction}\n\n```text" in commentary
        assert f"<p>{introduction}</p>" in render_html([finding])
        assert f"Target: {hosts[0]}" in output
        assert all(f"Target: {host}" not in output for host in hosts[1:])
        if count > 1:
            noun = "DC" if count == 2 else "DCs"
            assert f"(+{count - 1} more affected {noun})" in output
        assert step.table is None
        assert proof in output
        assert "unsigned NTLM/SASL bind" in output
        assert "Channel binding" not in output
    else:
        assert step.table is not None
        assert step.table.columns == (
            "DC", "Bind without CBT", "Bind with invalid CBT", "Assessment",
        )
        assert len(step.table.rows) == count
        assert all(
            row[1:] == (
                "Rejected (data 52e)", "Rejected (data 52e)", "Not enforced (inferred)",
            )
            for row in step.table.rows
        )
        assert "test-user" not in commentary
        assert "| DC | Bind without CBT | Bind with invalid CBT | Assessment |" in commentary
        assert "<th>DC</th>" in render_html([finding])
        assert "<td>Not enforced (inferred)</td>" in render_html([finding])
        assert "LDAP signing" not in commentary
    page, = screenshot_card_image_pages(finding)
    assert 'class="screenshot-card screenshot-card--probe"' in page
    if finding_id == "LDAP-001":
        assert '<mark class="screenshot-proof">bind succeeded</mark>' in page
    if finding_id == "LDAP-002":
        assert '<mark class="screenshot-proof">test-user</mark>' not in page
    assert all(f"Target: {host}" in record.stdout for host, record in zip(hosts, evidence))


@pytest.mark.parametrize("user_count", [1, 5, 6, 12])
def test_ldap_anonymous_screenshot_limits_users_and_controllers(monkeypatch, user_count):
    hosts = ["DC1.example.test", "DC2.example.test"]
    users = [f"user{index}" for index in range(user_count)]
    finding = load_finding("ldap", "LDAP-003")
    finding.affected_assets.extend(hosts)
    evidence = [
        CheckEvidence(
            f"ldap-anonymous-users-{host}", [],
            f"Target: {host}\nBind response: success\n"
            f"Search response: success; {user_count} user entries returned\nUsers:\n"
            + "\n".join(f"  {user}" for user in users),
            "",
        )
        for host in hosts
    ]

    def check():
        append_captured_evidence(evidence)
        return [], [finding]

    monkeypatch.setattr(unauthenticated, "ldap_check", check)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    unauthenticated.run_ldap_checks()

    step = finding.screenshot_steps[0]
    output = step.output
    assert len(finding.screenshot_steps) == 1
    assert f"Target: {hosts[0]}" in output and f"Target: {hosts[1]}" not in output
    assert "(+1 more affected DC)" in output
    assert step.table is None
    displayed_accounts = [
        line.strip() for line in output.splitlines() if line.startswith("  ")
    ]
    displayed = users if user_count <= 5 else users[:4]
    assert displayed_accounts[:len(displayed)] == displayed
    assert f"Search response: success; {user_count} user entries returned" in output
    assert not finding.technical_details
    if user_count > 5:
        assert displayed_accounts == [*displayed, f"(+{user_count - 4} more)"]
    else:
        assert displayed_accounts == displayed
    page, = screenshot_card_image_pages(finding)
    assert '<mark class="screenshot-proof">success</mark>' in page
    assert f'<mark class="screenshot-proof">{displayed[0]}</mark>' in page
    assert '<mark class="screenshot-proof">(+' not in page
    assert all(f"  {users[-1]}" in record.stdout for record in evidence)
