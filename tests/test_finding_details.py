import io
import socket
import struct
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest
from impacket.krb5.ccache import CCache, CountedOctetString, Credential, KeyBlockV4, Times
from impacket.krb5.ccache import Principal as CachePrincipal
from impacket.krb5.types import Principal
from impacket.ldap.ldap import LDAPSearchError
from impacket.ldap.ldapasn1 import SearchResultEntry
from impacket.ldap.ldaptypes import LDAP_SID
from rich.console import Console

from ad_kit.checks import (
    asreproast,
    delegations,
    kerberoast,
    password_not_required,
    pre2k,
)
from ad_kit.checks.ldap_info import is_sensitive_value
from ad_kit.commands.checks import policy, privileged, unauthenticated
from ad_kit.core import privileged as privileged_helpers
from ad_kit.core.checks import CheckEvidence, append_captured_evidence, capture_check_evidence
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import format_counted_commentary
from ad_kit.reporting.html import render_html, screenshot_card_image_pages
from ad_kit.reporting.json import integration_finding
from ad_kit.reporting.markdown import format_finding_sections


@pytest.mark.parametrize(("count", "expected"), [
    (0, "0"), (1, "one"), (2, "two"), (3, "three"), (4, "four"),
    (5, "five"), (6, "six"), (7, "seven"), (8, "eight"), (9, "nine"), (10, "10"),
])
def test_finding_commentary_spells_out_small_counts(count, expected):
    finding = Finding("TEST-001", "Example", "Found {count} {subject}.", "")
    format_counted_commentary(finding, count, "system", "systems")
    subject = "system" if count == 1 else "systems"
    assert finding.commentary == f"Found {expected} {subject}."


@pytest.mark.parametrize(("category", "finding_id"), [
    ("asreproast", "ASREP-001"), ("asreproast", "ASREP-002"),
    ("kerberoast", "KERB-001"), ("kerberoast", "KERB-002"),
])
def test_roasting_report_text_distinguishes_capture_and_discovery(category, finding_id):
    from ad_kit.core.findings import load_finding
    from ad_kit.reporting.markdown import parse_reference_link

    finding = load_finding(category, finding_id)
    format_counted_commentary(finding, 1, "account", "accounts", operator="tester")
    commentary = " ".join(format_finding_sections(finding)["Commentary"].split())
    assert "{operator}" not in commentary
    if category == "kerberoast" or finding_id == "ASREP-002":
        assert "authenticated as `tester` (standard user)" in commentary
    if category == "kerberoast":
        assert "SPN discovery does not confirm" in finding.commentary_note
    else:
        assert "without authentication" in commentary
        assert "password recovery was not" in finding.commentary_note
        assert finding.commentary_note.startswith("Offline password cracking")
        assert "Screenshot evidence" not in finding.commentary_note
    assert "offline" in finding.commentary_note.lower()
    assert "the following actions are recommended" not in finding.remediation
    assert all(" - " in parse_reference_link(ref)[0] for ref in finding.references)


@pytest.mark.parametrize(("category", "finding_id"), [
    ("asreproast", "ASREP-002"), ("kerberoast", "KERB-002"),
])
def test_roasting_context_has_no_unwanted_indentation_or_detection_prose(category, finding_id):
    from ad_kit.core.findings import load_finding

    finding = load_finding(category, finding_id)
    format_counted_commentary(finding, 1, "account", "accounts", operator="tester")
    commentary = format_finding_sections(finding)["Commentary"]
    assert "\n\n Where" not in commentary and "\n\n SPNs" not in commentary
    assert "\n\n Where" not in integration_finding(finding)["description"]
    assert "\n\n Where" not in render_html([finding])
    assert "The initial requests can be logged" not in commentary
    assert "may therefore be difficult to detect" not in commentary
    if category == "asreproast":
        assert "affected account. The returned AS-REP response" in commentary
    else:
        assert "that service. The returned service ticket" in commentary
        assert "SPNs are typically assigned to dedicated service accounts" in commentary
        assert "historical configurations, legacy applications, temporary testing" in commentary
        assert commentary.index("The operator authenticated") < (
            commentary.index("SPNs are typically assigned")
        )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("SQL Server Service Account", False),
        ("Secretarial Support", False),
        ("For VPN Test to be deleted after", False),
        ("Testing SQL", False),
        ("General SQL", False),
        ("Partner SQL Archive", False),
        ("Partner SQL", False),
        ("PASSWORD: example", True),
        ("secret: example", True),
        ("API key: example", True),
        ("Credentials stored here", True),
        ("passwordless account", False),
    ],
)
def test_ldap_keyword_matching_avoids_generic_services_and_partial_words(value, expected):
    assert is_sensitive_value(value) is expected


def test_kerberoast_parses_names_not_spns_and_ignores_other_output(monkeypatch, tmp_path):
    def row(spn, account, member):
        return f"{spn:<32}  {account:<16}  {member:<12}  <never>          <never>"

    output = "\n".join([
        "Impacket v0.13",
        row("ServicePrincipalName", "Name", "MemberOf").replace(
            "<never>", "PasswordLastSet", 1
        ),
        "-" * 32 + "  " + "-" * 16 + "  " + "-" * 12,
        row("MSSQLSvc/sql.example.test:1433", "SQL Service", ""),
        row("HTTP/web.example.test", "SQL Service", ""),
        row("HTTP/other.example.test", "websvc", ""),
        "",
        "[-] Principal: EXAMPLE\\websvc - ticket request failed",
    ])
    monkeypatch.setattr(kerberoast, "run_check", lambda *_args, **_kwargs: output)
    monkeypatch.setattr(kerberoast, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        kerberoast, "get_account_privileged_groups",
        lambda *_args: {"websvc": ["Domain Admins", "DNSAdmins"]},
    )

    result, findings = kerberoast.kerberoast_check("dc", "example.test", "user", "pw")
    assert result["accounts"] == ["SQL Service", "websvc"]
    assert result["account_count"] == 2
    assert result["privileged_groups"] == {"websvc": ["Domain Admins", "DNSAdmins"]}
    assert [finding.id for finding in findings] == ["KERB-001", "KERB-002"]
    assert "identified\ntwo accounts associated" in findings[0].commentary_after_excerpts
    assert "one privileged account associated with SPNs" in findings[1].evidence_table.introduction
    assert "Captured hash values" not in findings[1].commentary_note
    assert findings[0].evidence_in_commentary
    assert findings[0].evidence_table is not None
    assert findings[0].evidence_table.columns == ("Account", "Privileged Group")
    assert findings[0].evidence_table.rows == [
        ("SQL Service", "-"),
        ("websvc", "Domain Admins, DNSAdmins"),
    ]
    assert findings[1].evidence_in_commentary
    assert findings[1].evidence_table is not None
    assert findings[1].evidence_table.columns == ("Account", "Privileged Group")
    assert findings[1].evidence_table.rows == [("websvc", "Domain Admins, DNSAdmins")]
    for finding in findings:
        assert "Service Principal Names (SPNs)" in finding.commentary
        assert finding.evidence == []
        assert "Service Principal Names (SPNs)" in finding.remediation
    assert all("successfully requested" not in entry for f in findings for entry in f.evidence)


def test_kerberoast_rejects_unrecognised_output(monkeypatch, tmp_path):
    monkeypatch.setattr(kerberoast, "run_check", lambda *_args, **_kwargs: "Unexpected output")
    monkeypatch.setattr(kerberoast, "get_artefacts_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="Could not parse"):
        kerberoast.kerberoast_check("dc", "example.test", "user", "pw")


def test_kerberoast_empty_result_is_not_a_parse_error(monkeypatch, tmp_path):
    monkeypatch.setattr(kerberoast, "run_check", lambda *_args, **_kwargs: "No entries found!")
    monkeypatch.setattr(kerberoast, "get_artefacts_dir", lambda: tmp_path)
    result, findings = kerberoast.kerberoast_check("dc", "example.test", "user", "pw")
    assert result["accounts"] == [] and findings == []


def test_kerberoast_marks_embedded_credentials_as_sensitive(monkeypatch, tmp_path):
    calls = []

    def run(_name, command, **kwargs):
        calls.append((command, kwargs))
        return "No entries found!"

    monkeypatch.setattr(kerberoast, "run_check", run)
    monkeypatch.setattr(kerberoast, "get_artefacts_dir", lambda: tmp_path)
    kerberoast.kerberoast_check("dc", "example.test", "user", "secret")
    command, options = calls[0]
    assert command[1] == "example.test/user:secret"
    assert command[1] in options["sensitive_values"]
    assert "secret" in options["sensitive_values"]


@pytest.mark.parametrize("count", [1, 2])
def test_asreproast_finding_counts_use_correct_grammar(monkeypatch, tmp_path, count):
    accounts = [f"user{i}" for i in range(count)]
    (tmp_path / "domain-users-filtered.txt").write_text("\n".join(accounts), encoding="utf-8")
    (tmp_path / "asreproastable-users.txt").write_text(
        "\n".join(f"$krb5asrep$23${account}@example.test:hash" for account in accounts),
        encoding="utf-8",
    )
    monkeypatch.setattr(asreproast, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(asreproast, "run_check", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(
        asreproast, "get_account_privileged_groups",
        lambda *_args: {account: ["Domain Admins"] for account in accounts},
    )
    result, findings = asreproast.asreproast_check("dc", "example.test")
    _, privileged_findings = asreproast.asreproast_privileged_check(
        "dc", result["accounts"], "user", "pw"
    )
    count_word = {1: "one", 2: "two"}[count]
    account_word = "account" if count == 1 else "accounts"
    assert f"identified\n{count_word} user {account_word} configured" in (
        findings[0].commentary_after_excerpts
    )
    assert findings[0].evidence_in_commentary
    assert findings[0].evidence_table is not None
    assert findings[0].evidence_table.columns == ("Account",)
    assert findings[0].evidence_table.rows == [(account,) for account in accounts]
    assert findings[0].evidence == []
    assert privileged_findings[0].evidence_in_commentary
    assert privileged_findings[0].evidence_table is not None
    assert privileged_findings[0].evidence_table.columns == (
        "Account", "Privileged Group(s)"
    )
    assert privileged_findings[0].evidence_table.rows == [
        (account, "Domain Admins") for account in accounts
    ]
    assert privileged_findings[0].evidence == []
    report = render_html([findings[0], privileged_findings[0]])
    assert "<summary>Evidence</summary>" not in report
    assert "<h3>Evidence</h3>" not in report
    assert "<li>user0 (Domain Admins)</li>" in report
    assert f"{count_word} privileged {account_word}" in privileged_findings[0].evidence_table.introduction
    assert "monitored" not in privileged_findings[0].commentary
    assert "privileged Active Directory groups" in " ".join(
        privileged_findings[0].commentary.split()
    )


def test_asreproast_without_enum_uses_all_accounts(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(asreproast, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(
        asreproast,
        "run_check",
        lambda _name, args, **_kwargs: seen.append(args),
    )

    asreproast.asreproast_check("192.0.2.1", "example.test")

    assert "-usersfile" not in seen[0]
    assert "-all" in seen[0]


def test_asreproast_captured_output_redacts_hashes(monkeypatch, tmp_path):
    (tmp_path / "domain-users-filtered.txt").write_text("alice\n", encoding="utf-8")
    (tmp_path / "asreproastable-users.txt").write_text(
        "$krb5asrep$23$alice@example.test:secret-hash\n", encoding="utf-8",
    )
    monkeypatch.setattr(asreproast, "get_artefacts_dir", lambda: tmp_path)
    monkeypatch.setattr(asreproast, "run_check", lambda *_args, **_kwargs: "")
    with capture_check_evidence() as records:
        asreproast.asreproast_check("dc", "example.test")
    assert records[0].stdout == "$krb5asrep$23$alice@example.test:sec[REDACTED]"
    assert "secret-hash" not in records[0].stdout


def test_asrep_privileged_membership_uses_table_not_raw_screenshot(monkeypatch):
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_users_exported": True,
    })
    monkeypatch.setattr(unauthenticated, "require_collected_data", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    asrep_finding = Finding("ASREP-001", "AS-REP", "Comment", "Fix")
    privileged_finding = Finding(
        "ASREP-002", "Privileged AS-REP", "Comment", "Fix",
        evidence_table=EvidenceTable(
            "The following privileged accounts were identified:",
            ("Account", "Privileged Group(s)"),
            [("alice", "Domain Admins")],
        ),
        evidence_in_commentary=True,
    )
    monkeypatch.setattr(unauthenticated, "asreproast_check", lambda *_args: (
        {"accounts": ["alice"], "account_count": 1}, [asrep_finding]
    ))

    def lookup(*_args):
        append_captured_evidence([
            CheckEvidence("privileged-groups", [], "Raw privileged membership dump", "")
        ])
        return {"alice": ["Domain Admins"]}, [privileged_finding]

    monkeypatch.setattr(unauthenticated, "asreproast_privileged_check", lookup)
    unauthenticated.run_asreproast_checks("pw")

    report = render_html([privileged_finding])
    assert "Domain Admins" in report
    assert "Raw privileged membership dump" not in report
    assert all(
        step.title != "Privileged group membership"
        for step in privileged_finding.screenshot_steps
    )


@pytest.mark.parametrize("count", [1, 2])
def test_password_account_report_preserves_accounts_without_repeating_count(monkeypatch, count):
    accounts = [f"user{i}" for i in range(count)]
    monkeypatch.setattr(password_not_required, "query_password_flag_accounts", lambda *_args: accounts)
    result, findings = password_not_required.password_not_required_check(
        "dc", "user", "password", "example.test",
    )
    assert result["account_count"] == count
    assert findings[0].evidence_table.rows == [(account,) for account in accounts]
    assert "The returned account names and flags identified" not in findings[0].commentary


def _raise(error):
    raise error


def _setup_pre2k(monkeypatch, tmp_path, accounts):
    rows = [
        _ldap_entry(f"CN={account},DC=example,DC=test", {
            "sAMAccountName": [account.encode()], "userAccountControl": [b"4128"],
        })
        for account in accounts
    ]
    calls = []
    def search(*args, **kwargs):
        calls.append((args, kwargs))
        return rows, "dc"
    monkeypatch.setattr(pre2k, "authenticated_ldap_search", search)
    monkeypatch.setattr(pre2k, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(pre2k, "pre2k_cache_dir", lambda: tmp_path / "caches")
    class Cache:
        def fromTGT(self, *args):
            self.args = args
        def getData(self):
            return b"ticket-cache"
    monkeypatch.setattr(pre2k, "CCache", Cache)
    monkeypatch.setattr(pre2k, "_matching_tgt", lambda _cache, account, _domain: account)
    monkeypatch.setattr(
        pre2k, "getKerberosTGT", lambda *_args, **_kwargs: (b"ticket", None, b"old", b"session")
    )
    return calls


@pytest.mark.parametrize(("count", "noun", "count_word"), [
    (1, "account", "one"), (2, "accounts", "two"),
])
def test_pre2k_commentary_counts_identified_accounts(
    monkeypatch, tmp_path, count, noun, count_word
):
    _setup_pre2k(monkeypatch, tmp_path, [f"PC{i}$" for i in range(count)])
    results, findings = pre2k.pre2k_check("dc", "user", "password", "example.test")
    assert results["accounts_found"] == count
    assert f"{count_word}\ncandidate computer {noun}" in findings[0].commentary
    assert "authenticated as `user` (standard user)" in findings[0].commentary
    assert "recent password change" not in findings[0].commentary
    assert "Ticket Granting Ticket (TGT)" in findings[0].commentary
    assert f"for {count_word} computer {noun}" in findings[0].commentary
    assert not findings[0].commentary_note
    assert findings[0].evidence_table.rows == [(f"PC{i}$",) for i in range(count)]


def test_pre2k_counts_accounts_when_tgt_request_is_denied(monkeypatch, tmp_path):
    _setup_pre2k(monkeypatch, tmp_path, ["LAB-PRE2K$"])
    error = pre2k.KerberosError(error=pre2k.constants.ErrorCodes.KDC_ERR_PREAUTH_FAILED.value)
    monkeypatch.setattr(pre2k, "getKerberosTGT", lambda *_args, **_kwargs: _raise(error))
    results, findings = pre2k.pre2k_check("dc", "user", "password", "example.test")
    assert results["accounts_found"] == 1
    assert results["accounts"] == ["LAB-PRE2K$"]
    assert results["tgt_obtained"] is False
    assert results["account_tgts"] == {"lab-pre2k": "Failed"}
    assert not findings


def test_pre2k_attributes_ticket_results_to_each_account(monkeypatch, tmp_path):
    _setup_pre2k(monkeypatch, tmp_path, ["FIRST$", "SECOND$", "THIRD$"])
    requests = []
    def request(principal, password, domain, *args, **kwargs):
        requests.append((str(principal), password, domain, kwargs))
        if str(principal) == "second":
            raise OSError("KDC unavailable")
        return (b"ticket", None, b"old", b"session")
    monkeypatch.setattr(pre2k, "getKerberosTGT", request)
    incomplete = []
    monkeypatch.setattr(pre2k, "record_incomplete", lambda *args: incomplete.append(args))
    results, findings = pre2k.pre2k_check("dc", "user", "password", "example.test")
    assert results["account_tgts"] == {
        "first": "Successful", "second": "Error", "third": "Successful"
    }
    assert results["accounts"] == ["FIRST$", "SECOND$", "THIRD$"]
    assert "for two computer accounts" in findings[0].commentary
    assert findings[0].evidence_table.rows == [("FIRST$",), ("THIRD$",)]
    assert requests[0] == ("first", "first", "example.test", {"kdcHost": "dc"})
    assert len(requests) == 3 and incomplete[0][0] == "Pre2K TGT acquisition"


@pytest.mark.parametrize("error", [
    pre2k.SessionKeyDecryptionError("secret ticket data", None, None, None, None),
    pre2k.InvalidChecksum("secret ticket data"),
])
def test_pre2k_decryption_errors_are_incomplete_without_leaking_ticket(
    monkeypatch, tmp_path, error
):
    _setup_pre2k(monkeypatch, tmp_path, ["FIRST$"])
    incomplete = []
    monkeypatch.setattr(pre2k, "getKerberosTGT", lambda *_args, **_kwargs: _raise(error))
    monkeypatch.setattr(pre2k, "record_incomplete", lambda *args: incomplete.append(args))
    results, findings = pre2k.pre2k_check("dc", "user", "password", "example.test")
    assert results["account_tgts"] == {"first": "Error"} and not findings
    assert incomplete and "decrypted or verified" in incomplete[0][2]
    assert "secret ticket data" not in (tmp_path / "pre2k.txt").read_text()


def test_pre2k_shows_each_account_and_its_ticket_result(monkeypatch, tmp_path):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
        "dc_controllers": [{"ip": "dc", "hostname": "dc.example.test"}],
    })
    monkeypatch.setattr(policy, "validate_pre2k_ldap", lambda *_args: (True, ""))
    monkeypatch.setattr(policy, "pre2k_check", lambda *_args: ({
        "accounts": ["FIRST$", "SECOND$", "THIRD$"],
        "account_tgts": {"first": "Successful", "second": "Failed"},
        "tickets": {"first$": object()},
    }, []))
    policy.run_pre2k_checks("pw")
    text = output.getvalue()
    assert "FIRST$" in text and "Successful" in text
    assert "SECOND$" in text and "Failed" in text
    assert "THIRD$" in text and "Unknown" in text
    assert "Accounts Identified" not in text


def _mock_pre2k_cache(client=b"lab-pre2k@EXAMPLE.TEST",
                       server=b"krbtgt/EXAMPLE.TEST@EXAMPLE.TEST"):
    def principal(value):
        return SimpleNamespace(prettyPrint=lambda: value)

    class Ticket(dict):
        def toTGT(self):
            return {"ticket": "test"}

    credential = Ticket(client=principal(client), server=principal(server))
    cache = SimpleNamespace(
        principal=principal(client), getCredential=lambda *_args, **_kwargs: credential
    )
    return cache, credential


@pytest.mark.parametrize("valid_identity", [True, False])
def test_pre2k_direct_kerberos_uses_matching_ticket_and_verifies_identity(
    monkeypatch, tmp_path, valid_identity
):
    _, credential = _mock_pre2k_cache(client=b"LAB-PRE2K$@EXAMPLE.TEST")
    connections = []
    class Connection:
        def __init__(self, url, **kwargs):
            self.url = url
            self.options = kwargs
            self.closed = False
            connections.append(self)
        def kerberosLogin(self, *args, **kwargs):
            self.args, self.kwargs = args, kwargs
        def close(self):
            self.closed = True
    monkeypatch.setattr(pre2k, "LDAPConnection", Connection)
    monkeypatch.setattr(pre2k, "get_evidence_dir", lambda: tmp_path)
    def verify(_connection, username):
        assert username == "LAB-PRE2K$"
        if not valid_identity:
            raise ValueError("identity not confirmed")
        return "u:EXAMPLE\\LAB-PRE2K$"
    monkeypatch.setattr(pre2k, "verify_ldap_identity", verify)
    success, reason = pre2k.validate_pre2k_ldap(
        "LAB-PRE2K$", "example.test", "192.0.2.1", credential, "dc.example.test"
    )
    assert success is valid_identity
    assert bool(reason) is not valid_identity
    connection = connections[0]
    assert connection.url == "ldap://dc.example.test"
    assert connection.options["dstIp"] == "192.0.2.1"
    assert connection.args == ("LAB-PRE2K$", "")
    assert connection.kwargs["TGT"] == {"ticket": "test"}
    assert connection.kwargs["useCache"] is False
    assert connection.closed
    assert "Kerberos LDAP" in (tmp_path / "pre2k-ldap-lab-pre2k.txt").read_text()


def test_pre2k_validates_a_serialized_impacket_ticket_cache(tmp_path):
    cache = CCache()
    cache.setDefaultHeader()
    cache.principal = CachePrincipal()
    cache.principal.fromPrincipal(Principal("lab-pre2k@EXAMPLE.TEST"))
    server = CachePrincipal()
    server.fromPrincipal(Principal("krbtgt/EXAMPLE.TEST@EXAMPLE.TEST"))
    credential = Credential()
    credential["client"] = cache.principal
    credential["server"] = server
    credential["key"] = KeyBlockV4()
    credential["key"]["keytype"] = 18
    credential["key"]["keyvalue"] = b"test-key"
    credential["key"]["keylen"] = len(b"test-key")
    credential["time"] = Times()
    credential.ticket = CountedOctetString()
    credential.ticket["data"] = b"test-ticket"
    credential.ticket["length"] = len(b"test-ticket")
    credential.secondTicket = CountedOctetString()
    credential.secondTicket["data"] = b""
    credential.secondTicket["length"] = 0
    cache.credentials.append(credential)
    (tmp_path / "lab-pre2k.ccache").write_bytes(cache.getData())
    loaded = CCache.loadFile(str(tmp_path / "lab-pre2k.ccache"))
    assert pre2k._matching_tgt(loaded, "LAB-PRE2K$", "example.test") is not None


@pytest.mark.parametrize(("client", "server"), [
    (b"other@EXAMPLE.TEST", b"krbtgt/EXAMPLE.TEST@EXAMPLE.TEST"),
    (b"lab-pre2k@EXAMPLE.TEST", b"ldap/DC@EXAMPLE.TEST"),
])
def test_pre2k_rejects_mismatched_ticket_identity(client, server):
    cache, _ = _mock_pre2k_cache(client=client, server=server)
    with pytest.raises(ValueError):
        pre2k._matching_tgt(cache, "LAB-PRE2K$", "example.test")


def test_pre2k_direct_probe_queries_exact_candidates_and_saves_current_ticket(
    monkeypatch, tmp_path
):
    calls = _setup_pre2k(monkeypatch, tmp_path, ["LAB-PRE2K$"])
    results, findings = pre2k.pre2k_check("dc", "user", "secret", "example.test")
    assert calls[0][0][5] == "(&(objectClass=computer)(userAccountControl=4128))"
    assert calls[0][0][6] == ["sAMAccountName", "userAccountControl"]
    assert results["account_tgts"] == {"lab-pre2k": "Successful"}
    assert results["tickets"] == {"lab-pre2k$": "LAB-PRE2K$"}
    assert (tmp_path / "caches" / "lab-pre2k.ccache").read_bytes() == b"ticket-cache"
    assert findings and "secret" not in (tmp_path / "pre2k.txt").read_text()


def test_pre2k_cache_failure_keeps_tgt_and_validatable_ticket(monkeypatch, tmp_path):
    _setup_pre2k(monkeypatch, tmp_path, ["LAB-PRE2K$"])
    incomplete = []
    monkeypatch.setattr(pre2k, "record_incomplete", lambda *args: incomplete.append(args))
    monkeypatch.setattr(pre2k, "_save_cache", lambda *_args: _raise(OSError("disk full")))
    results, findings = pre2k.pre2k_check("dc", "user", "secret", "example.test")
    assert results["tgt_obtained"] and results["tickets"]["lab-pre2k$"]
    assert findings and incomplete[0][0] == "Pre2K ticket cache"


def test_pre2k_converts_real_impacket_tgt_to_cache_and_validation_ticket(monkeypatch, tmp_path):
    from impacket.krb5.asn1 import AS_REP, EncASRepPart, seq_set
    from impacket.krb5.crypto import Key, _enctype_table
    from pyasn1.codec.der import encoder

    original_match = pre2k._matching_tgt
    _setup_pre2k(monkeypatch, tmp_path, ["LAB-PRE2K$"])
    monkeypatch.setattr(pre2k, "CCache", CCache)
    monkeypatch.setattr(pre2k, "_matching_tgt", original_match)
    old_key = Key(23, b"o" * 16)
    session_key = Key(23, b"s" * 16)
    cipher = _enctype_table[23]
    reply_part = EncASRepPart()
    reply_part["key"]["keytype"] = 23
    reply_part["key"]["keyvalue"] = session_key.contents
    reply_part["last-req"][0]["lr-type"] = 0
    reply_part["last-req"][0]["lr-value"] = "20261128000000Z"
    reply_part["nonce"] = 1
    reply_part["flags"] = pre2k.constants.encodeFlags([])
    reply_part["authtime"] = "20261128000000Z"
    reply_part["starttime"] = "20261128000000Z"
    reply_part["endtime"] = "20261129000000Z"
    reply_part["srealm"] = "EXAMPLE.TEST"
    server = Principal("krbtgt/EXAMPLE.TEST", type=2)
    seq_set(reply_part, "sname", server.components_to_asn1)

    reply = AS_REP()
    reply["pvno"] = 5
    reply["msg-type"] = 11
    reply["crealm"] = "EXAMPLE.TEST"
    seq_set(reply, "cname", Principal("lab-pre2k", type=1).components_to_asn1)
    reply["ticket"]["tkt-vno"] = 5
    reply["ticket"]["realm"] = "EXAMPLE.TEST"
    seq_set(reply["ticket"], "sname", server.components_to_asn1)
    reply["ticket"]["enc-part"]["etype"] = 23
    reply["ticket"]["enc-part"]["cipher"] = b"encrypted-ticket"
    reply["enc-part"]["etype"] = 23
    reply["enc-part"]["cipher"] = cipher.encrypt(
        old_key, 3, encoder.encode(reply_part), b"c" * 8
    )
    monkeypatch.setattr(
        pre2k, "getKerberosTGT",
        lambda *_args, **_kwargs: (encoder.encode(reply), cipher, old_key, session_key),
    )
    results, _ = pre2k.pre2k_check("dc", "user", "password", "example.test")
    assert results["tickets"]["lab-pre2k$"].toTGT()["sessionKey"].contents == session_key.contents
    cache = CCache.loadFile(str(tmp_path / "caches" / "lab-pre2k.ccache"))
    assert pre2k._matching_tgt(cache, "LAB-PRE2K$", "example.test") is not None


def test_pre2k_rejects_bad_ldap_rows_and_limits_password_to_fourteen_characters(
    monkeypatch, tmp_path
):
    calls = _setup_pre2k(monkeypatch, tmp_path, ["ABCDEFGHIJKLMNO$", "BAD$"])
    incomplete, requests = [], []
    monkeypatch.setattr(pre2k, "record_incomplete", lambda *args: incomplete.append(args))
    rows = [
        _ldap_entry("CN=long,DC=example,DC=test", {
            "sAMAccountName": [b"ABCDEFGHIJKLMNO$"], "userAccountControl": [b"4128"],
        }),
        _ldap_entry("CN=bad,DC=example,DC=test", {"sAMAccountName": [b"BAD$"]}),
    ]
    monkeypatch.setattr(pre2k, "authenticated_ldap_search", lambda *_args, **_kwargs: (rows, "dc"))
    def request(principal, password, *_args, **_kwargs):
        requests.append((str(principal), password))
        return b"ticket", None, b"old", b"session"
    monkeypatch.setattr(pre2k, "getKerberosTGT", request)
    results, _ = pre2k.pre2k_check("dc", "user", "secret", "example.test")
    assert results["accounts"] == ["ABCDEFGHIJKLMNO$"]
    assert requests == [("abcdefghijklmno", "abcdefghijklmn")]
    assert incomplete[0][0] == "Pre2K account discovery"
    assert not calls


def test_pre2k_invalid_acquired_ticket_does_not_get_saved(monkeypatch, tmp_path):
    _setup_pre2k(monkeypatch, tmp_path, ["LAB-PRE2K$"])
    monkeypatch.setattr(pre2k, "_matching_tgt", lambda *_args: _raise(ValueError("wrong identity")))
    results, findings = pre2k.pre2k_check("dc", "user", "password", "example.test")
    assert results["tgt_obtained"] and findings
    assert not results["tickets"] and "ValueError" in results["ticket_errors"]["lab-pre2k$"]
    assert not (tmp_path / "caches").exists()


def test_pre2k_resolves_hostname_from_target_rootdse(monkeypatch):
    connections = []
    class Connection:
        def __init__(self, url, **kwargs):
            self.url, self.options, self.closed = url, kwargs, False
            connections.append(self)
        def search(self, **kwargs):
            self.query = kwargs
            return [_ldap_entry("", {"dnsHostName": [b"dc.example.test"]})]
        def close(self):
            self.closed = True
    monkeypatch.setattr(pre2k, "LDAPConnection", Connection)
    assert pre2k.resolve_dc_hostname("192.0.2.1", "example.test") == "dc.example.test"
    assert connections[0].options["dstIp"] == "192.0.2.1"
    assert connections[0].query["searchBase"] == "" and connections[0].query["scope"] == 0
    assert connections[0].closed


def test_pre2k_command_evidence_and_validation_are_reported(monkeypatch, tmp_path):
    output = io.StringIO()
    console = Console(file=output, width=200, force_terminal=True, color_system="truecolor")
    monkeypatch.setattr(policy, "console", console)
    monkeypatch.setattr(
        policy, "print_section", lambda title: console.print(f"[{title}]", markup=False)
    )
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "standard_user": "user", "domain": "example.test",
        "dc_controllers": [
            {"ip": "192.0.2.2", "hostname": "wrong.example.test"},
            {"ip": "192.0.2.1", "hostname": "dc.example.test"},
        ],
    })
    finding = Finding("PRE2K-001", "Pre2k", "Comment", "Fix")
    recorded, incomplete, validations = [], [], []

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "pre2k", [], "Method: authenticated LDAP and Kerberos\n"
            "PC1$: TGT successfully obtained.\nPC2$: TGT successfully obtained.\n", "",
        )])
        return {
            "accounts": [f"PC{index}$" for index in range(1, 8)],
            "account_tgts": {
                f"pc{index}": "Successful" if index < 3 else "Failed"
                for index in range(1, 8)
            },
            "tickets": {"pc1$": "ticket-1", "pc2$": "ticket-2"},
        }, [finding]

    def validate(account, domain, ip, credential, dc_hostname):
        validations.append((account, domain, ip, credential, dc_hostname))
        name = account.removesuffix("$").lower()
        append_captured_evidence([CheckEvidence(
            f"pre2k-ldap-{name}", [],
            (
                "LDAP dc 389 DC [-] LDAP failed" if account == "PC2$"
                else "Method: signed Kerberos LDAP\nBind response: authenticated as PC1$"
            ), "",
        )])
        if account == "PC2$":
            return False, "LDAP failed"
        return True, ""

    monkeypatch.setattr(policy, "pre2k_check", check)
    monkeypatch.setattr(policy, "validate_pre2k_ldap", validate)
    monkeypatch.setattr(policy, "record_findings", recorded.extend)
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))
    policy.run_pre2k_checks("secret")
    text = output.getvalue()
    assert [row[0] for row in validations] == ["PC1$", "PC2$"]
    assert [row[3] for row in validations] == ["ticket-1", "ticket-2"]
    assert all(row[4] == "dc.example.test" for row in validations)
    assert "LDAP Validation" in text and "Unknown" in text
    assert "PC1$: TGT successfully obtained." in text
    assert "1. Enumerating pre-created accounts and requesting TGTs" in text
    assert "2. Validating TGTs against LDAP" in text
    assert "\x1b[48;2;255;255;204m" not in text
    assert text.count("2. Validating TGTs against LDAP") == 1
    assert "nxc" not in text
    assert "authenticated as PC1$" in text and "LDAP failed" in text
    assert "[Full output:" not in text and "env KRB5CCNAME" not in text
    assert incomplete == [("Pre2K LDAP validation", "PC2$", "LDAP failed")]
    assert recorded == [finding] and not finding.evidence
    assert finding.evidence_in_commentary
    assert not finding.evidence_introduction
    assert not finding.show_evidence_heading
    commentary = format_finding_sections(finding)["Commentary"]
    assert "Account: PC1$\nTGT request: Successful" in commentary
    assert "Bind response: authenticated as PC1$" in commentary
    assert "LDAP failed" in commentary
    assert "The following proof-of-concept evidence" not in commentary
    assert "`PC1$` authenticated to LDAP using a Kerberos TGT." not in commentary
    assert "ticket-1" not in commentary and "secret" not in commentary
    assert "Evidence" not in commentary
    assert "secret" not in text
    html = render_html(recorded)
    assert "<h3>Evidence</h3>" not in html
    preview = html.split('<details class="screenshot-preview">')[1]
    preview = preview.split("</details>")[0]
    assert preview.count('class="screenshot-card screenshot-card--probe"') == 1
    assert "1. Enumerating pre-created accounts and requesting TGTs" in preview
    step = recorded[0].screenshot_steps[0]
    assert step.table is None
    assert "Account: PC1$\nTGT request: Successful" in step.output
    assert "Account: PC3$\nTGT request: Failed" in step.output
    assert "(+2 more candidate accounts)" in step.output
    assert "PC6$" not in step.output
    assert not finding.technical_details
    assert "2. Validating TGTs against LDAP" in preview
    assert "Bind response: authenticated as PC1$" in preview
    assert "LDAP failed" in preview
    assert "secret" not in preview and "ticket-1" not in preview
    assert "`PC1$` authenticated to LDAP using a Kerberos TGT." not in preview


def test_pre2k_invalid_ticket_preserves_tgt_finding(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
        "dc_controllers": [{"ip": "192.0.2.1", "hostname": "dc.example.test"}],
    })
    finding = Finding("PRE2K-001", "Pre2k", "Comment", "Fix")
    monkeypatch.setattr(policy, "pre2k_check", lambda *_args: ({
        "accounts": ["PC1$"], "tgt_obtained": True, "account_tgts": {"pc1": "Successful"},
        "tickets": {}, "ticket_errors": {"pc1$": "ticket did not match"},
    }, [finding]))
    monkeypatch.setattr(
        policy, "validate_pre2k_ldap",
        lambda *_args: pytest.fail("Must not use an unverified cache"),
    )
    recorded, incomplete = [], []
    monkeypatch.setattr(policy, "record_findings", recorded.extend)
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))
    policy.run_pre2k_checks("secret")
    assert recorded == [finding]
    assert incomplete and "ticket did not match" in incomplete[0][2]
    assert "Unknown" in output.getvalue()


@pytest.mark.parametrize("lookup_succeeds", [True, False])
def test_pre2k_uses_target_rootdse_if_controller_mapping_is_missing(monkeypatch, lookup_succeeds):
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "domain": "example.test", "standard_user": "user",
        "dc_controllers": [{"ip": "192.0.2.2", "hostname": "wrong.example.test"}],
    })
    monkeypatch.setattr(policy, "pre2k_check", lambda *_args: ({
        "accounts": ["PC1$"], "tgt_obtained": True, "account_tgts": {"pc1": "Successful"},
        "tickets": {"pc1$": "ticket"},
    }, []))
    calls, incomplete = [], []
    def resolve(ip, domain):
        assert (ip, domain) == ("192.0.2.1", "example.test")
        if not lookup_succeeds:
            raise OSError("DC lookup failed")
        return "dc.example.test"
    monkeypatch.setattr(policy, "resolve_dc_hostname", resolve)
    monkeypatch.setattr(
        policy, "validate_pre2k_ldap",
        lambda *args: (calls.append(args) or True, ""),
    )
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    policy.run_pre2k_checks("secret")
    if lookup_succeeds:
        assert calls[0][-1] == "dc.example.test" and not incomplete
    else:
        assert not calls and "DC lookup failed" in incomplete[0][2]


def test_pre2k_unattributed_tgt_records_incomplete(monkeypatch):
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(policy, "pre2k_check", lambda *_args: ({
        "accounts": ["PC1$"], "tgt_obtained": True, "account_tgts": {},
    }, []))
    incomplete = []
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))
    monkeypatch.setattr(policy, "record_findings", lambda *_args: None)
    policy.run_pre2k_checks("secret")
    assert incomplete and "no matching account" in incomplete[0][2]


def test_delegation_parses_enabled_accounts_from_netexec_table(monkeypatch):
    prefix = "LDAP 10.0.0.1 389 DC01 "

    def row(account, kind, delegation, rights):
        return prefix + f"{account:<15} {kind:<15} {delegation:<35} {rights}"

    output = "\n".join([
        prefix + "[+] EXAMPLE\\user:[REDACTED]",
        row("AccountName", "AccountType", "DelegationType", "DelegationRightsTo"),
        row("-" * 15, "-" * 15, "-" * 35, "-" * 40),
        row("SQL Service", "Person", "Unconstrained", "N/A"),
        row("very-long-service-account", "Person", "Unconstrained", "N/A"),
        row("fifteenlettersx  service", "Person", "Unconstrained", "N/A"),
        row("SQL Service", "Person", "Constrained w/ Protocol Transition", "HTTP/web"),
        row("DC01$", "Computer", "Unconstrained", "N/A"),
        row("AzureADKerberos$", "Computer", "Unconstrained", "N/A"),
        row("other", "Person", "Constrained", "HTTP/web"),
        row("rbcd", "Computer", "Resource-Based Constrained", "server$"),
        row("rbcd", "Computer", "Resource-Based Constrained", "server$"),
        row("rbcd", "Computer", "Resource-Based Constrained", "other server$"),
        row("poppy", "Person", "Resource-Based Constrained", "freya"),
    ])
    calls = []

    def run(name, command):
        calls.append((name, command))
        return output

    parsed = delegations.parse_delegation_output(run("delegation-find", ["--find-delegation"]))
    monkeypatch.setattr(delegations, "_find_delegation", lambda *_args: parsed)
    monkeypatch.setattr(delegations, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(delegations, "load_dc_hostnames", lambda: ["dc01.example.test"])
    monkeypatch.setattr(delegations, "get_privileged_users", lambda *_args: {"sql service"})
    monkeypatch.setattr(
        delegations, "get_account_privileged_groups",
        lambda *_args: {"sql service": ["Domain Admins"]},
    )
    result, findings = delegations.delegation_check("dc", "user", "pw")
    assert len(calls) == 1 and calls[0][1][-1] == "--find-delegation"
    assert result == {
        "unconstrained": [
            "SQL Service", "fifteenlettersx  service", "very-long-service-account"
        ],
        "protocol_transition": ["SQL Service"],
        "resource_based": [
            ("poppy", "freya"), ("rbcd", "other server$"), ("rbcd", "server$")
        ],
    }
    assert [finding.id for finding in findings] == [
        "DELEG-001", "DELEG-002", "DELEG-004", "DELEG-003"
    ]
    for finding in findings:
        assert finding.commentary.count("The operator authenticated as `user`") == 1
        assert "`LDAPConnection`" in finding.commentary
        assert "{count}" not in finding.commentary
        assert finding.commentary_note_after_evidence
        assert bool(finding.commentary_note) is (finding.id != "DELEG-001")
        assert "\n\n- " in finding.remediation
        assert all(reference.startswith("[") for reference in finding.references)
    assert "identified three enabled accounts" in " ".join(findings[0].commentary.split())
    assert "configured for unconstrained delegation." in " ".join(findings[0].commentary.split())
    assert "identified one enabled account" in " ".join(findings[1].commentary.split())
    assert "three principal-to-resource relationships" in " ".join(findings[2].commentary.split())
    assert "direct, nested, and primary-group membership" in " ".join(findings[3].commentary.split())
    for finding in findings[:2]:
        assert "<li>SQL Service</li>" in render_html([finding])
        assert "- SQL Service" in integration_finding(finding)["description"]
        assert "<th>Account</th>" not in render_html([finding])
    assert "<th>Account</th>" in render_html([findings[-1]])
    assert findings[-1].evidence_table.introduction == (
        "The following privileged account was configured with a Kerberos delegation mechanism:"
    )
    assert findings[-1].evidence_table.columns == ("Account", "Delegation Type", "Privileged Group")
    assert findings[-1].evidence_table.rows == [
        (
            "SQL Service", "Unconstrained and Constrained with Protocol Transition",
            "Domain Admins",
        ),
    ]
    rbcd_finding = findings[2]
    assert rbcd_finding.evidence_in_commentary
    assert rbcd_finding.evidence_table.columns == ("Principal", "Resource")
    assert rbcd_finding.evidence_table.rows == [
        ("poppy", "freya"), ("rbcd", "other server$"), ("rbcd", "server$")
    ]


@pytest.mark.parametrize("count", [1, 6])
def test_delegation_output_cards_preserve_context_and_move_diagnostics_to_notes(monkeypatch, count):
    names = ["alice", *[f"account{index}" for index in range(1, count)]]
    findings = [
        Finding("DELEG-001", "Unconstrained", "", "", evidence_table=EvidenceTable(
            "", ("Account",), [(name,) for name in names],
        )),
        Finding("DELEG-002", "Transition", "", "", evidence_table=EvidenceTable(
            "", ("Account",), [(name,) for name in names],
        )),
        Finding("DELEG-003", "Privileged", "", "", evidence_table=EvidenceTable(
            "", ("Account", "Delegation Type", "Group"),
            [(name, "Unconstrained and Constrained with Protocol Transition",
              "Unknown" if name == "alice" else "Domain Admins")
             for name in names],
        )),
        Finding("DELEG-004", "RBCD", "", "", evidence_table=EvidenceTable(
            "", ("Principal", "Resource"), [("source", name) for name in names],
        )),
    ]
    for finding in findings:
        finding.evidence_in_commentary = True
    recorded = []
    monkeypatch.setattr(privileged, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user",
    })
    monkeypatch.setattr(privileged, "record_findings", recorded.extend)

    def check(*_args):
        append_captured_evidence([
            CheckEvidence(
                "delegation-find", [],
                "Target: dc\nBind response: authenticated as 'u:EXAMPLE\\\\user'\n"
                "Filter: (userAccountControl=*)\n"
                + "".join(
                    f"Object: 'CN={name},DC=example,DC=test'\n"
                    f"  sAMAccountName: '{name}'\n  userAccountControl: '17302016'\n"
                    "  msDS-AllowedToDelegateTo: 'cifs/server.example.test'\n"
                    + ("  msDS-AllowedToDelegateTo: 'http/second.example.test'\n"
                       if name == "alice" else "")
                    + "  msDS-AllowedToActOnBehalfOfOtherIdentity: b'\\x01\\x00'\n"
                    for name in names
                ),
                "LDAP diagnostic containing password",
            ),
            CheckEvidence(
                "delegation-principals-1", [], "Error: LDAP lookup failed", "",
            ),
        ])
        return {
            "unconstrained": ["alice"], "protocol_transition": ["alice"],
            "resource_based": [("source", "alice")],
        }, findings

    monkeypatch.setattr(privileged, "delegation_check", check)
    privileged.run_delegation_checks("password")
    assert recorded == findings
    for finding in recorded:
        assert len(finding.screenshot_steps) == 1
        step = finding.screenshot_steps[0]
        assert step.table is None and step.wide and not step.wrap
        assert "Filter:" not in step.output and "Bind response" not in step.output
        assert "\\x01" not in step.output
        assert "password" not in step.output + finding.commentary_note
        assert "LDAP diagnostic containing [REDACTED]" in finding.commentary_note
        assert "Principal resolution also reported: `LDAP lookup failed`" in finding.commentary_note
        assert not finding.technical_details
        assert finding.commentary_note_after_evidence
        assert finding.evidence_table is not None and len(finding.evidence_table.rows) == count
        assert ("(+1 more " in step.output) == (count == 6)
        assert not finding.commentary_excerpts
        description = integration_finding(finding)["description"]
        assert "```" not in description
        assert "A summary of the captured LDAP delegation results was:" not in description
        if finding.id == "DELEG-001":
            assert description.count("alice") == 1
            assert "- alice" in description
            assert "<li>alice</li>" in render_html([finding])
            assert finding.evidence_table.rows == [(name,) for name in names]
        if finding.id in {"DELEG-002", "DELEG-003"}:
            assert len(finding.additional_evidence_tables) == 1
            targets = finding.additional_evidence_tables[0]
            assert targets.rows == [
                ("alice", "cifs/server.example.test"),
                ("alice", "http/second.example.test"),
                *((name, "cifs/server.example.test") for name in names[1:]),
            ]
            assert f"| {names[-1]} | cifs/server.example.test |" in description
        else:
            assert not finding.additional_evidence_tables
        if finding.id == "DELEG-004":
            assert step.output.count("Resource: ") == min(count, 5)
            assert "Referenced principal: source" in step.output
            assert step.output.count("Descriptor: ") == 1
            assert "userAccountControl" not in step.output
        else:
            assert step.output.count("Account: ") == min(count, 5)
            assert "userAccountControl: '17302016'" in step.output
            assert ("msDS-AllowedToDelegateTo: 'cifs/server.example.test'" in step.output) == (
                finding.id in {"DELEG-002", "DELEG-003"}
            )
        page, = screenshot_card_image_pages(finding)
        assert "screenshot-card--probe" in page
        assert 'class="screenshot-table"' not in page
        assert '<mark class="screenshot-proof">Unknown</mark>' not in page
        assert '<mark class="screenshot-proof">alice</mark>' in page
    assert "membership details could not be verified" in findings[2].commentary_note


@pytest.mark.parametrize("output", [
    "",
    "LDAP 10.0.0.1 389 DC01 [-] [REMOVED] Use --find-delegation instead.",
    "LDAP 10.0.0.1 389 DC01 [-] LDAP search failed",
    "LDAP 10.0.0.1 389 DC01 AccountName     AccountType     DelegationType"
    "                      DelegationRightsTo\n"
    "LDAP 10.0.0.1 389 DC01 malformed table row",
    "LDAP 10.0.0.1 389 DC01 [-] No entries found!\n"
    "LDAP 10.0.0.1 389 DC01 Skipping item, cannot process due to error",
])
def test_delegation_rejects_failed_or_unrecognised_output(output):
    with pytest.raises(CheckExecutionError):
        delegations.parse_delegation_output(output)


def test_delegation_accepts_netexec_empty_result():
    output = "LDAP 10.0.0.1 389 DC01 [-] No entries found!"
    assert delegations.parse_delegation_output(output) == (set(), set(), set())


def test_rbcd_only_is_recorded_with_principal_and_resource(monkeypatch):
    prefix = "LDAP 192.0.2.1 389 DC01 "
    header = f"{'AccountName':<15} {'AccountType':<15} {'DelegationType':<35} DelegationRightsTo"
    row = f"{'poppy':<15} {'Person':<15} {'Resource-Based Constrained':<35} freya"
    parsed = delegations.parse_delegation_output(prefix + header + "\n" + prefix + row)
    monkeypatch.setattr(delegations, "_find_delegation", lambda *_args: parsed)
    monkeypatch.setattr(delegations, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(delegations, "load_dc_hostnames", lambda: ["dc01.example.test"])
    monkeypatch.setattr(delegations, "get_privileged_users", lambda *_args: set())

    result, findings = delegations.delegation_check("dc", "user", "pw")

    assert result["resource_based"] == [("poppy", "freya")]
    assert [finding.id for finding in findings] == ["DELEG-004"]
    assert "poppy" in render_html(findings) and "freya" in render_html(findings)
    description = integration_finding(findings[0])["description"]
    assert "| poppy | freya |" in description
    assert findings[0].evidence_table.columns == ("Principal", "Resource")
    assert findings[0].evidence_table.rows == [("poppy", "freya")]


def test_direct_delegation_search_resolves_descriptor_principals(monkeypatch):
    import struct

    from ad_kit.checks.ldap import _sid_bytes

    sid = "S-1-5-21-255-512-65535-1100"
    trustee = _sid_bytes(sid)
    ace = struct.pack("<BBHI", 0, 0, 8 + len(trustee), 0x100) + trustee
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace), 1, 0) + ace
    descriptor = struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl
    rows = [
        _ldap_entry("CN=service,DC=example,DC=test", {
            "sAMAccountName": [b"service"], "userAccountControl": [b"17301504"],
            "msDS-AllowedToDelegateTo": [b"HTTP/server"],
        }),
        _ldap_entry("CN=server,DC=example,DC=test", {
            "sAMAccountName": [b"server$"], "userAccountControl": [b"4096"],
            "msDS-AllowedToActOnBehalfOfOtherIdentity": [descriptor],
        }),
    ]
    monkeypatch.setattr(delegations, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    calls = []

    def lookup(_name, _dc, _domain, _user, _password, sids, _attributes):
        calls.append(sids)
        return {sid: {"samaccountname": [b"poppy"], "useraccountcontrol": [b"512"]}}

    monkeypatch.setattr(delegations, "sid_entries", lookup)
    assert delegations._find_delegation("dc", "example.test", "user", "pw") == (
        {"service"}, {"service"}, {("poppy", "server$")},
    )
    assert calls == [[sid]]


@pytest.mark.parametrize("data", [b"", b"\x01" + b"\x00" * 19, b"\x01" * 24])
def test_direct_delegation_rejects_malformed_security_descriptors(data):
    with pytest.raises(ValueError):
        delegations._descriptor_sids(data)


def test_direct_delegation_decodes_real_security_descriptor():
    sid = bytes.fromhex("01020000000000052000000020020000")
    ace = struct.pack("<BBHI", 0, 0, 8 + len(sid), 0x100) + sid
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace), 1, 0) + ace
    descriptor = struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl
    assert delegations._descriptor_sids(descriptor) == {"S-1-5-32-544"}
    unsupported_ace = bytearray(descriptor)
    unsupported_ace[28] = 255
    with pytest.raises(ValueError):
        delegations._descriptor_sids(bytes(unsupported_ace))


def test_direct_delegation_reports_unresolved_principals(monkeypatch):
    row = _ldap_entry("CN=server,DC=example,DC=test", {
        "sAMAccountName": [b"server$"], "userAccountControl": [b"4096"],
        "msDS-AllowedToActOnBehalfOfOtherIdentity": [b"descriptor"],
    })
    sid = "S-1-5-21-1-2-3-1000"
    incomplete = []
    monkeypatch.setattr(delegations, "authenticated_ldap_search", lambda *_args: ([row], "dc"))
    monkeypatch.setattr(delegations, "_descriptor_sids", lambda _data: {sid})
    monkeypatch.setattr(delegations, "sid_entries", lambda *_args: {})
    monkeypatch.setattr(delegations, "record_incomplete", lambda *args: incomplete.append(args))
    assert delegations._find_delegation("dc", "example.test", "user", "pw") == (
        set(), set(), set(),
    )
    assert incomplete and incomplete[0][1] == sid


def test_direct_delegation_excludes_disabled_rbcd_principals(monkeypatch):
    row = _ldap_entry("CN=server,DC=example,DC=test", {
        "sAMAccountName": [b"server$"], "userAccountControl": [b"4096"],
        "msDS-AllowedToActOnBehalfOfOtherIdentity": [b"descriptor"],
    })
    sid = "S-1-5-21-1-2-3-1000"
    monkeypatch.setattr(delegations, "authenticated_ldap_search", lambda *_args: ([row], "dc"))
    monkeypatch.setattr(delegations, "_descriptor_sids", lambda _data: {sid})
    monkeypatch.setattr(delegations, "sid_entries", lambda *_args: {
        sid: {"samaccountname": [b"disabled"], "useraccountcontrol": [b"514"]},
    })
    assert delegations._find_delegation("dc", "example.test", "user", "pw") == (
        set(), set(), set(),
    )


def test_delegation_parses_older_dynamic_width_netexec_table():
    prefix = "LDAP 10.0.0.1 389 DC01 "
    header = f"{'AccountName':<30} {'AccountType':<16} {'DelegationType':<35} DelegationRightsTo"
    row = f"{'service account':<30} {'Person':<16} {'Unconstrained':<35} N/A"
    assert delegations.parse_delegation_output(prefix + header + "\n" + prefix + row) == (
        {"service account"}, set(), set()
    )


@pytest.mark.parametrize("kind", ["delegation", "kerberoast", "asreproast"])
def test_affected_accounts_are_shown_in_correct_rows(monkeypatch, kind):
    output = io.StringIO()
    module = unauthenticated if kind == "asreproast" else privileged
    monkeypatch.setattr(module, "console", Console(file=output, width=160))
    monkeypatch.setattr(module, "print_section", lambda *_args: None)
    monkeypatch.setattr(module, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(module, "record_findings", lambda *_args: None)
    monkeypatch.setattr(module, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_users_exported": True,
    })
    if kind == "delegation":
        monkeypatch.setattr(module, "delegation_check", lambda *_args: (
            {
                "unconstrained": ["service[red]"],
                "protocol_transition": [],
                "resource_based": [("poppy", "freya")],
            }, []
        ))
        module.run_delegation_checks("pw")
        assert "service[red]" in output.getvalue()
        assert "Protocol Transition" in output.getvalue()
        assert "poppy -> freya" in output.getvalue()
    elif kind == "kerberoast":
        monkeypatch.setattr(module, "kerberoast_check", lambda *_args: (
            {"account_count": 1, "accounts": ["svc"], "privileged_groups": {}}, []
        ))
        module.run_kerberoast_checks("pw")
        assert "svc" in output.getvalue()
    else:
        monkeypatch.setattr(module, "require_collected_data", lambda *_args: None)
        monkeypatch.setattr(module, "asreproast_check", lambda *_args: (
            {"account_count": 2, "accounts": ["alice", "admin"]}, []
        ))
        monkeypatch.setattr(
            module, "asreproast_privileged_check",
            lambda *_args: ({"admin": ["Domain Admins", "DNSAdmins"]}, []),
        )
        module.run_asreproast_checks("pw")
        text = output.getvalue()
        assert "alice" in text
        assert text.count("admin") == 1
        assert "Domain Admins" in text and "DNSAdmins" in text


def _ldap_entry(dn, attributes):
    entry = SearchResultEntry()
    entry["objectName"] = dn
    for index, (name, values) in enumerate(attributes.items()):
        attribute = entry["attributes"].getComponentType().clone()
        attribute["type"] = name
        for value_index, value in enumerate(values):
            attribute["vals"].setComponentByPosition(value_index, value)
        entry["attributes"].setComponentByPosition(index, attribute)
    return entry


def _group_entry(name, rid, attributes):
    sid = LDAP_SID()
    sid.fromCanonical(f"S-1-5-21-1-2-3-{rid}")
    return _ldap_entry(f"CN={name},DC=example,DC=test", {
        "cn": [name.encode()], "objectSid": [sid.getData()], **attributes,
    })


def _member_entry(name, *, kind="user", primary=None):
    attributes = {
        "cn": [name.encode()], "sAMAccountName": [name.encode()],
        "objectClass": [kind.encode()],
    }
    if primary is not None:
        attributes["primaryGroupID"] = [str(primary).encode()]
    return _ldap_entry(f"CN={name},DC=example,DC=test", attributes)


def test_privileged_members_classify_objects_and_read_sid():
    sid = LDAP_SID()
    sid.fromCanonical("S-1-5-21-1-2-3-500")
    entry = _ldap_entry("CN=Renamed,DC=example,DC=test", {
        "cn": [b"Renamed"], "sAMAccountName": [b"renamed"],
        "objectClass": [b"user"], "objectSid": [sid.getData()],
    })
    _, member, _ = privileged_helpers._entry_name(entry)
    assert (member.name, member.kind, member.sid) == ("renamed", "user", "S-1-5-21-1-2-3-500")

    computer = _ldap_entry("CN=Server,DC=example,DC=test", {
        "cn": [b"Server"], "sAMAccountName": [b"SERVER$"],
        "objectClass": [b"user", b"computer"],
    })
    assert privileged_helpers._entry_name(computer)[1].kind == "computer"
    assert privileged_helpers._entry_name(_member_entry("admins", kind="group"))[1].kind == "group"


def test_privileged_groups_resolve_nested_and_primary_members(monkeypatch, tmp_path):
    monkeypatch.setattr(privileged_helpers, "require_session", lambda: {
        "domain": "example.test", "excluded_users": ["excluded"],
    })
    monkeypatch.setattr(privileged_helpers, "PRIVILEGED_GROUPS", (
        "Domain Admins", "DNSAdmins", "Exchange Windows Permissions",
    ))
    found = [
        _group_entry("Domain Admins", 512, {}),
        _group_entry("DNSAdmins", 1101, {}),
    ]

    class Connection:
        def __init__(self):
            self.searches = []
            self.closed = False
            self._socket = SimpleNamespace(settimeout=lambda _timeout: None)

        def login(self, **kwargs):
            pass

        def search(self, **kwargs):
            self.searches.append(kwargs)
            query = kwargs["searchFilter"]
            if "(objectClass=group)" in query:
                return found
            if query.startswith("(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins"):
                # BOB only belongs via a group nested under Domain Admins; the
                # matching-rule-in-chain filter resolves that in one pass.
                return [_member_entry("ALICE"), _member_entry("BOB"), _member_entry("excluded")]
            if query.startswith("(memberOf:1.2.840.113556.1.4.1941:=CN=DNSAdmins"):
                return [_member_entry("ALICE")]
            assert "(primaryGroupID=" in query
            return [_member_entry("primary", primary=512)]

        def close(self):
            self.closed = True

    connections = []

    def connect(*_args, **_kwargs):
        connection = Connection()
        connections.append(connection)
        return connection

    monkeypatch.setattr(privileged_helpers, "LDAPConnection", connect)
    monkeypatch.setattr(
        privileged_helpers, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\user"
    )
    monkeypatch.setattr(privileged_helpers, "get_evidence_dir", lambda: tmp_path)
    groups = privileged_helpers.get_privileged_group_members("dc", "user", "pw")
    assert groups == {
        "Domain Admins": ["ALICE", "BOB", "primary"],
        "DNSAdmins": ["ALICE"], "Exchange Windows Permissions": [],
    }
    _, typed = privileged_helpers.get_privileged_group_members_with_types("dc", "user", "pw")
    assert [(member.name, member.kind) for member in typed["Domain Admins"]] == [
        ("ALICE", "user"), ("BOB", "user"), ("primary", "user"),
    ]
    evidence = (tmp_path / "privileged-groups.txt").read_text(encoding="utf-8")
    assert "Group member details: Domain Admins" in evidence
    assert "'primary'; type: user; SID: not returned" in evidence
    assert connections[-1].closed
    assert privileged_helpers.get_account_privileged_groups(
        "dc", "user", "pw", ["alice", "bob", "ordinary"]
    ) == {"alice": ["Domain Admins", "DNSAdmins"], "bob": ["Domain Admins"]}


def test_privileged_group_search_failure_is_incomplete_and_redacted(monkeypatch, tmp_path):
    monkeypatch.setattr(privileged_helpers, "require_session", lambda: {"domain": "example.test"})

    class Connection:
        _socket = SimpleNamespace(settimeout=lambda _timeout: None)

        def login(self, **kwargs):
            pass

        def search(self, **kwargs):
            raise LDAPSearchError(error=4, errorString="size limit: fake-secret")

        def close(self):
            self.closed = True

    connection = Connection()
    monkeypatch.setattr(privileged_helpers, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(
        privileged_helpers, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\user"
    )
    monkeypatch.setattr(privileged_helpers, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError) as error:
        privileged_helpers.get_privileged_group_members("dc", "user", "fake-secret")
    assert "fake-secret" not in str(error.value)
    assert "fake-secret" not in (tmp_path / "privileged-groups.txt").read_text(encoding="utf-8")
    assert connection.closed


@pytest.mark.parametrize("stage", ["authentication", "search"])
def test_privileged_group_ldap_timeout_is_reported(monkeypatch, tmp_path, stage):
    monkeypatch.setattr(privileged_helpers, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(privileged_helpers, "_LDAP_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(privileged_helpers, "get_evidence_dir", lambda: tmp_path)
    client, server = socket.socketpair()

    class Connection:
        _socket = client
        closed = False

        def login(self, **kwargs):
            if stage == "authentication":
                self._socket.recv(1)

        def search(self, **kwargs):
            self._socket.recv(1)

        def close(self):
            self._socket.close()
            self.closed = True

    connection = Connection()
    monkeypatch.setattr(privileged_helpers, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(privileged_helpers, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\user")
    try:
        with pytest.raises(CheckExecutionError, match="timed out after"):
            privileged_helpers.get_privileged_group_members("dc", "user", "secret")
    finally:
        server.close()

    assert connection.closed
    evidence = (tmp_path / "privileged-groups.txt").read_text(encoding="utf-8")
    assert stage in evidence and "timed out after" in evidence
    assert "secret" not in evidence


@pytest.mark.parametrize("failure", ["identity", "badmember", "unexpected", "duplicate"])
def test_privileged_groups_reject_unverifiable_results(monkeypatch, tmp_path, failure):
    monkeypatch.setattr(privileged_helpers, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(privileged_helpers, "PRIVILEGED_GROUPS", ("Domain Admins",))

    class Connection:
        closed = False
        _socket = SimpleNamespace(settimeout=lambda _timeout: None)

        def login(self, **kwargs):
            pass

        def search(self, **kwargs):
            query = kwargs["searchFilter"]
            if "(objectClass=group)" in query:
                if failure == "unexpected":
                    return [object()]
                if failure == "duplicate":
                    group = _group_entry("Domain Admins", 512, {})
                    return [group, group]
                return [_group_entry("Domain Admins", 512, {})]
            if failure == "badmember" and query.startswith("(memberOf:"):
                return [_ldap_entry("CN=alice,DC=example,DC=test", {})]
            return []

        def close(self):
            self.closed = True

    def verify(*_args):
        if failure == "identity":
            raise ValueError("LDAP did not confirm the requested authenticated identity.")
        return "u:EXAMPLE\\user"

    connection = Connection()
    monkeypatch.setattr(privileged_helpers, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(privileged_helpers, "verify_ldap_identity", verify)
    monkeypatch.setattr(privileged_helpers, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError):
        privileged_helpers.get_privileged_group_members("dc", "user", "pw")
    assert connection.closed


def test_privileged_groups_escape_filters_and_fall_back_to_dn(monkeypatch, tmp_path):
    monkeypatch.setattr(privileged_helpers, "require_session", lambda: {"domain": "example.test"})
    group = "Admin (Tier*)"
    monkeypatch.setattr(privileged_helpers, "PRIVILEGED_GROUPS", (group, "Empty"))
    member_dn = r"CN=Unknown\*User,DC=example,DC=test"

    class Connection:
        _socket = SimpleNamespace(settimeout=lambda _timeout: None)

        def login(self, **kwargs):
            pass

        def search(self, **kwargs):
            query = kwargs["searchFilter"]
            if "(objectClass=group)" in query:
                assert r"(cn=Admin \28Tier\2a\29)" in query
                return [
                    _group_entry(group, 512, {}),
                    _group_entry("Empty", 513, {}),
                ]
            if query.startswith("(memberOf:"):
                if "Admin" in query:
                    assert (
                        r"(memberOf:1.2.840.113556.1.4.1941:=CN=Admin \28Tier\2a\29,"
                        r"DC=example,DC=test)" == query
                    )
                    # No cn/sAMAccountName (e.g. a foreign security principal); the
                    # distinguished name is kept as the reported name.
                    return [_ldap_entry(member_dn, {"objectClass": [b"foreignSecurityPrincipal"]})]
                return []
            assert "(primaryGroupID=" in query
            return []

        def close(self):
            pass

    monkeypatch.setattr(
        privileged_helpers, "LDAPConnection", lambda *_args, **_kwargs: Connection()
    )
    monkeypatch.setattr(
        privileged_helpers, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\user"
    )
    monkeypatch.setattr(privileged_helpers, "get_evidence_dir", lambda: tmp_path)
    assert privileged_helpers.get_privileged_group_members("dc", "user", "pw") == {
        group: [member_dn], "Empty": [],
    }


@pytest.mark.parametrize("kind", ["asreproast", "kerberoast"])
@pytest.mark.parametrize("groups", [{}, {"admin": ["Domain Admins", "DNSAdmins"]}, None])
def test_roasting_tables_show_groups_only_when_known_or_unknown(monkeypatch, kind, groups):
    output = io.StringIO()
    module = unauthenticated if kind == "asreproast" else privileged
    monkeypatch.setattr(module, "console", Console(file=output, width=160))
    monkeypatch.setattr(module, "print_section", lambda *_args: None)
    monkeypatch.setattr(module, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(module, "record_findings", lambda *_args: None)
    monkeypatch.setattr(module, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_users_exported": True,
    })
    if kind == "asreproast":
        monkeypatch.setattr(module, "require_collected_data", lambda *_args: None)
        monkeypatch.setattr(module, "asreproast_check", lambda *_args: (
            {"accounts": ["alice", "Admin"], "account_count": 2}, []
        ))
        def lookup(*_args):
            if groups is None:
                raise CheckExecutionError("groups", [], stderr="lookup failed")
            return groups, []
        monkeypatch.setattr(module, "asreproast_privileged_check", lookup)
        monkeypatch.setattr(module, "record_incomplete", lambda *_args: None)
        module.run_asreproast_checks("pw")
    else:
        monkeypatch.setattr(module, "kerberoast_check", lambda *_args: (
            {"accounts": ["alice", "Admin"], "account_count": 2, "privileged_groups": groups}, []
        ))
        module.run_kerberoast_checks("pw")
    text = output.getvalue()
    assert text.count("alice") == 1 and text.count("Admin ") == 1
    assert ("Privileged Group" in text) == (groups is None or bool(groups))
    if groups:
        assert "Domain Admins" in text and "DNSAdmins" in text
    if groups is None:
        assert text.count("Unknown") == 2


@pytest.mark.parametrize("kind", ["asreproast", "kerberoast"])
def test_roasting_tables_show_no_accounts(monkeypatch, kind):
    output = io.StringIO()
    module = unauthenticated if kind == "asreproast" else privileged
    monkeypatch.setattr(module, "console", Console(file=output, width=160))
    monkeypatch.setattr(module, "print_section", lambda *_args: None)
    monkeypatch.setattr(module, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(module, "record_findings", lambda *_args: None)
    monkeypatch.setattr(module, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_users_exported": True,
    })
    if kind == "asreproast":
        monkeypatch.setattr(module, "require_collected_data", lambda *_args: None)
        monkeypatch.setattr(module, "asreproast_check", lambda *_args: (
            {"accounts": [], "account_count": 0}, []
        ))
        module.run_asreproast_checks("pw")
    else:
        monkeypatch.setattr(module, "kerberoast_check", lambda *_args: (
            {"accounts": [], "account_count": 0, "privileged_groups": {}}, []
        ))
        module.run_kerberoast_checks("pw")
    assert "None found" in output.getvalue()
    assert "Privileged Group" not in output.getvalue()


def test_ldap_info_displays_accounts_without_sensitive_values(monkeypatch):
    output = io.StringIO()
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", lambda *_args: None)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(privileged, "ldap_info_check", lambda *_args: {
        "descriptions": [
            {"user": "alice", "value": "password: hidden"},
            {"user": "bob", "value": "SQL Server Service Account"},
        ],
        "info_fields": [],
        "user_passwords": ["User: charlie userPassword: hidden-hash"],
        "unix_passwords": [],
    })
    privileged.run_ldap_info_checks("pw")
    text = output.getvalue()
    assert "alice" in text and "charlie" in text
    assert "description" in text and "userPassword" in text
    assert "bob" not in text and "hidden" not in text


@pytest.mark.parametrize(("host_count", "omission"), [
    (0, None), (1, None), (2, "(+1 more host)"), (7, "(+6 more hosts)"),
])
def test_coercion_shows_only_matching_redacted_example(monkeypatch, host_count, omission):
    output = io.StringIO()
    recorded = []
    monkeypatch.setattr(
        privileged, "console",
        Console(file=output, width=160, force_terminal=True, color_system="truecolor"),
    )
    monkeypatch.setattr(privileged, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", recorded.extend)
    monkeypatch.setattr(
        privileged, "require_session", lambda: {"standard_user": "user", "dc_ip": "192.0.2.1"}
    )
    monkeypatch.setattr(privileged, "coercion_check", lambda *_args: {
        "coercion_dcs": ({
            "DC1": ["DFSCoerce", "MSEven", "PetitPotam"],
            **{f"DC{index}": ["other"] for index in range(2, host_count + 1)},
        } if host_count else {}),
    })

    @contextmanager
    def evidence():
        yield [
            CheckEvidence(
                "coercion-plus", ["nxc", "-p", "***", "-M", "coerce_plus"],
                "SMB 192.0.2.1 445 DC1 VULNERABLE, DFSCoerce\n"
                "SMB 192.0.2.2 445 DC2 VULNERABLE, other\n"
                "SMB 192.0.2.1 445 DC1 VULNERABLE, MSEven\n"
                "SMB 192.0.2.1 445 DC1 VULNERABLE, PetitPotam",
                "",
            ),
        ]

    monkeypatch.setattr(privileged, "capture_check_evidence", evidence)
    privileged.run_coercion_checks("password")
    text = output.getvalue()
    assert ("Command Evidence" in text) is bool(host_count)
    assert ("VULNERABLE, PetitPotam" in text) is bool(host_count)
    assert ("VULNERABLE, DFSCoerce" in text) is bool(host_count)
    assert ("VULNERABLE, MSEven" in text) is bool(host_count)
    assert "Authentication coercion methods" not in text
    assert "\x1b[48;2;255;255;204m" not in text
    assert "DC2 VULNERABLE" not in text
    assert "password" not in text
    if host_count:
        excerpt, = recorded[0].commentary_excerpts
        assert excerpt.language == "bash"
        introduction = "The captured command and a sample of the NetExec results were:"
        description = integration_finding(recorded[0])["description"]
        assert f"could be reached and bound to.\n\n{introduction}\n\n```bash" in description
        assert f"<p>{introduction}</p>" in render_html(recorded)
        assert "$ nxc" in excerpt.output and "DC1 VULNERABLE" in excerpt.output
        assert "DC2 VULNERABLE" not in excerpt.output
        assert "password" not in excerpt.output
        assert len(recorded[0].screenshot_steps) == 1
        assert recorded[0].screenshot_steps[0].wide
        assert not recorded[0].screenshot_steps[0].wrap
        assert len(screenshot_card_image_pages(recorded[0])) == 1
        preview = render_html(recorded).split('<details class="screenshot-preview">')[1]
        preview = preview.split("</details>")[0]
        assert '<mark class="screenshot-proof">DFSCoerce</mark>' in preview
        assert "RPC interface reachable and bindable" in preview
        assert "VULNERABLE" not in preview
        if omission:
            assert omission in preview
            assert omission not in text
        else:
            assert "more host" not in preview
        assert "Domain Controllers and methods" not in preview
        assert 'class="screenshot-table"' not in preview
        assert "DC2 VULNERABLE" not in preview and "password" not in preview


def test_coercion_methods_are_shown_for_each_host(monkeypatch):
    output = io.StringIO()
    recorded_findings = []
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", recorded_findings.extend)
    monkeypatch.setattr(
        privileged, "require_session", lambda: {"standard_user": "user", "dc_ip": "192.0.2.1"}
    )
    monkeypatch.setattr(privileged, "coercion_check", lambda *_args: {
        "coercion_dcs": {"DC1": ["PetitPotam", "PrinterBug"], "DC2": ["DFSCoerce"]},
    })

    privileged.run_coercion_checks("pw")

    lines = output.getvalue().splitlines()
    assert any("DC1" in line and "PetitPotam, PrinterBug" in line for line in lines)
    assert any("DC2" in line and "DFSCoerce" in line for line in lines)
    table = recorded_findings[0].evidence_table
    assert table.columns == ("Domain Controller and methods",)
    finding = recorded_findings[0]
    assert finding.affected_assets == ["dc1", "dc2"]
    assert "identified two\nsystems on which interfaces" in finding.commentary
    markdown = format_finding_sections(finding)["Commentary"]
    assert "Domain\nControllers (DCs)" in finding.commentary
    assert "The following DCs had" in markdown
    assert "- DC1: PetitPotam, PrinterBug" in markdown
    assert "- DC2: DFSCoerce" in markdown
    assert "1. Domain Controller" not in markdown
    html = render_html([finding])
    assert "<li>DC1: PetitPotam, PrinterBug</li>" in html
    assert "<li>DC2: DFSCoerce</li>" in html
    assert not finding.technical_details
    assert "without\nsending coercion requests" in finding.commentary_note
    assert "Technical details" not in integration_finding(finding)["description"]
    assert "**Note**:" in markdown
    assert '<h4>Technical details</h4>' not in html
    assert 'href="https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/coerce_plus.py"' in html


def test_coercion_evidence_list_escapes_items():
    finding = privileged.load_finding("coercion", "COERCE-001")
    finding.evidence_table = privileged.EvidenceTable(
        "Detected methods:", ("Domain Controller and methods",), [("DC|1: <method>",)]
    )
    markdown = format_finding_sections(finding)["Evidence"]
    assert "- DC|1: &lt;method&gt;" in markdown
    html = render_html([finding])
    assert "<li>DC|1: &lt;method&gt;</li>" in html


def test_coercion_commentary_combines_explanation_and_examples():
    finding = privileged.load_finding("coercion", "COERCE-001")
    commentary = format_finding_sections(finding)["Commentary"]
    assert (
        "attacker-controlled systems. Techniques such as PrinterBug" in commentary
    )


def test_local_admin_screenshots_only_include_affected_hosts(monkeypatch):
    findings = []
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_computers_exported": True,
    })
    monkeypatch.setattr(policy, "require_collected_data", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "record_findings", findings.extend)

    def check(*_args):
        append_captured_evidence([
            CheckEvidence("local-admin-WS01", [], "Target: WS01\nResult: succeeded", ""),
            CheckEvidence("local-admin-DC01", [], "Target: DC01\nResult: succeeded", ""),
            CheckEvidence("local-admin-WS02", [], "Target: WS02\nResult: denied", ""),
        ])
        return {"hosts": ["WS01"], "domain_controllers": ["DC01"]}

    monkeypatch.setattr(policy, "local_admin_check", check)
    policy.run_local_admin_checks("password")
    assert [step.output for step in findings[0].screenshot_steps] == [
        "Target: WS01\nResult: succeeded"
    ]
    assert [step.output for step in findings[1].screenshot_steps] == [
        "Target: DC01\nResult: succeeded"
    ]
    assert findings[0].evidence_in_commentary
    assert findings[0].evidence_table is not None
    assert findings[0].evidence_table.rows == [("WS01",)]
    assert findings[1].evidence_in_commentary
    assert findings[1].evidence_table is not None
    assert findings[1].evidence_table.rows == [("DC01",)]
    assert all(not finding.technical_details for finding in findings)
    for finding, host in zip(findings, ("WS01", "DC01"), strict=True):
        commentary = format_finding_sections(finding)["Commentary"]
        assert f"```text\nTarget: {host}" in commentary
        assert "WS02" not in commentary
        assert commentary.index("```text") < commentary.index(f"- {host}")
    for finding in findings:
        assert "authenticated as `user` (standard user) over Server Message Block (SMB)" in (
            " ".join(finding.commentary.split())
        )
    assert "Active Directory (AD)" not in findings[0].commentary
    assert "Active Directory environments" in findings[0].commentary
    assert "does not conclusively establish group membership" in " ".join(
        findings[0].commentary_note.split()
    )
    assert "No files were created or modified" in findings[0].commentary_note
    assert findings[0].commentary_note_after_evidence
    assert findings[1].commentary_note_after_evidence
    assert findings[0].remediation.startswith(
        "To reduce the risks associated with excessive local administrative"
    )
    assert findings[1].remediation.startswith(
        "To reduce the risk of Active Directory (AD) compromise arising from"
    )
    assert findings[0].references[0] == (
        "[Microsoft - Local Accounts]"
        "(https://learn.microsoft.com/en-us/windows/security/identity-protection/"
        "access-control/local-accounts)"
    )
    report = render_html(findings)
    assert "<summary>Evidence</summary>" not in report
    assert "<h3>Evidence</h3>" not in report
    assert "<li>WS01</li>" in report
    assert "<li>DC01</li>" in report
    assert report.index("<li>WS01</li>") < report.index(
        "<strong>Note</strong>: Access to the ADMIN$ share indicates"
    )


def test_local_admin_screenshot_shows_share_connection(monkeypatch):
    findings = []
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_computers_exported": True,
    })
    monkeypatch.setattr(policy, "require_collected_data", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "record_findings", findings.extend)

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "local-admin-WS01", [], "Target: WS01\n"
            "Method: authenticated SMB login and ADMIN$ connection (no files created)\n"
            "Result: ADMIN$ share connection succeeded (indicates local administrator access)",
            "",
        )])
        return {"hosts": ["WS01"], "domain_controllers": []}

    monkeypatch.setattr(policy, "local_admin_check", check)
    policy.run_local_admin_checks("password")
    step = findings[0].screenshot_steps[0]
    assert step.table is None
    assert step.new_card
    assert step.output == (
        "Target: WS01\n"
        "Method: authenticated SMB login and ADMIN$ connection (no files created)\n"
        "Result: ADMIN$ share connection succeeded (indicates local administrator access)"
    )
    assert step.highlights == (r"^Result: ADMIN\$ share connection succeeded",)
    report = render_html(findings)
    screenshot = report.split('<details class="screenshot-preview">')[1].split("</details>")[0]
    assert 'class="screenshot-card screenshot-card--probe"' in screenshot
    assert '<table class="screenshot-table">' not in screenshot
    assert ".screenshot-card--probe {" in report
    assert "background: #f6f7f9; color: #1f2937; border: 1px solid #cbd5e1;" in report
    assert "background: #fff; border: 1px solid #e2e8f0; border-radius: 4px;" in report
    assert ".screenshot-card--probe .screenshot-proof { background: #fce8b2; }" in report
    assert (
        '<mark class="screenshot-proof">Result: ADMIN$ share connection succeeded '
        "(indicates local administrator access)</mark>"
    ) in screenshot
    assert not findings[0].technical_details
    assert "no administrative functionality was exercised" in " ".join(
        findings[0].commentary_note.split()
    )
    assert "`ADMIN$` share indicates local administrator access" in (
        format_finding_sections(findings[0])["Commentary"]
    )


@pytest.mark.parametrize("kind", ["local_admin", "adcs", "pre2k", "tombstone"])
def test_other_checks_show_known_affected_objects(monkeypatch, tmp_path, kind):
    module = (
        privileged if kind == "adcs"
        else unauthenticated if kind == "tombstone"
        else policy
    )
    output = io.StringIO()
    recorded_findings = []
    monkeypatch.setattr(module, "console", Console(file=output, width=160))
    monkeypatch.setattr(module, "print_section", lambda *_args: None)
    monkeypatch.setattr(module, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(module, "record_findings", recorded_findings.extend)
    monkeypatch.setattr(module, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_computers_exported": True,
    })
    if kind == "local_admin":
        monkeypatch.setattr(module, "require_collected_data", lambda *_args: None)
        monkeypatch.setattr(module, "local_admin_check", lambda *_args: {
            "hosts": ["WS01"], "domain_controllers": [],
        })
        module.run_local_admin_checks("pw")
        expected = "WS01"
        assert "Standard User has indicated administrative access" not in output.getvalue()
    elif kind == "adcs":
        monkeypatch.setattr(module, "adcs_check", lambda *_args: ({"ESC1": ["Template1"]}, []))
        monkeypatch.setattr(module, "print_info", lambda *_args: None)
        module.run_adcs_checks("pw")
        expected = "Template1"
    elif kind == "pre2k":
        monkeypatch.setattr(module, "record_incomplete", lambda *_args: None)
        monkeypatch.setattr(module, "pre2k_check", lambda *_args: (
            {
                "accounts_found": 1,
                "accounts": ["OLDPC$"],
                "tgt_obtained": True,
                "account_tgts": {"oldpc": "Successful"},
            },
            [Finding("PRE2K-001", "Pre2k", "", "")],
        ))
        module.run_pre2k_checks("pw")
        expected = "OLDPC$"
        assert "Account" in output.getvalue()
        assert "TGT Acquisition" in output.getvalue()
        assert "Successful" in output.getvalue()
    else:
        monkeypatch.setattr(module, "track_items", lambda items, _label: items)
        monkeypatch.setattr(module, "tombstone_check", lambda *_args: {
            "dc_hostname": "DC1", "deleted_objects": 1,
            "sam_account_names": ["deleted-user"], "status": "Enumerated",
        })
        module.run_tombstone_checks("pw")
        expected = "deleted-user"
    assert expected in output.getvalue()
    if kind == "local_admin":
        assert "one domain-joined system" in recorded_findings[0].commentary
        assert recorded_findings[0].evidence == []
        assert recorded_findings[0].evidence_table is not None
        assert recorded_findings[0].evidence_table.introduction == (
            "The following systems had indicated local administrator access:"
        )
        assert recorded_findings[0].evidence_table.rows == [("WS01",)]
        assert "<li>WS01</li>" in render_html(recorded_findings)
    if kind == "tombstone":
        assert "authenticated as `user` (standard user)" in recorded_findings[0].commentary
        assert recorded_findings[0].evidence == []
        assert recorded_findings[0].evidence_table.rows == [("DC1", "1")]
        assert recorded_findings[0].commentary_note_after_evidence


@pytest.mark.parametrize(("count", "names", "show_note"), [
    (36, ["account"], True),
    (1, ["account"], False),
    (0, [], False),
    (None, [], False),
])
def test_tombstone_explains_fewer_account_names(monkeypatch, count, names, show_note):
    notes = []
    monkeypatch.setattr(unauthenticated, "console", Console(file=io.StringIO()))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "print_info", notes.append)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(unauthenticated, "tombstone_check", lambda *_args: {
        "dc_hostname": "DC1", "deleted_objects": count,
        "sam_account_names": names, "status": "Enumerated",
    })
    unauthenticated.run_tombstone_checks("pw")
    assert len(notes) == 1 + int(show_note)
    assert "DC1 DC" in notes[0]
    if count is not None:
        assert f"A total of {count} deleted" in notes[0]
    else:
        assert "could not be determined" in notes[0]
    if show_note:
        assert "Only returned sAMAccountName values are listed" in notes[1]


def test_tombstone_table_and_notes_remain_per_controller(monkeypatch):
    output = io.StringIO()
    notes = []
    monkeypatch.setattr(unauthenticated, "console", Console(file=output, width=160))
    monkeypatch.setattr(unauthenticated, "print_section", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "print_info", notes.append)
    monkeypatch.setattr(unauthenticated, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(unauthenticated, "record_findings", lambda *_args: None)
    monkeypatch.setattr(unauthenticated, "track_items", lambda items, _label: items)
    monkeypatch.setattr(unauthenticated, "require_session", lambda: {
        "dc_ip": "dc1", "dc_ips": ["dc1", "dc2"],
        "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(unauthenticated, "tombstone_check", lambda dc, *_args: {
        "dc_hostname": dc.upper(), "deleted_objects": 1 if dc == "dc1" else 0,
        "sam_account_names": ["alice"] if dc == "dc1" else [],
        "status": "Enumerated" if dc == "dc1" else "No deleted objects",
    })
    unauthenticated.run_tombstone_checks("pw")
    text = output.getvalue()
    assert "Domain Controller" not in text and "Deleted Objects" not in text
    assert text.count("Standard User Access") == 2
    assert "Deleted AD objects accessible to Standard User" not in text
    assert notes == [
        "A total of 1 deleted object was identified on the DC1 DC.",
        "A total of 0 deleted objects were identified on the DC2 DC.",
    ]


def test_local_admin_dc_finding_preserves_affected_hosts(monkeypatch):
    findings = []
    monkeypatch.setattr(policy, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(policy, "print_section", lambda *_args: None)
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "domain_computers_exported": True,
    })
    monkeypatch.setattr(policy, "local_admin_check", lambda *_args: {
        "hosts": [], "domain_controllers": ["DC1", "DC2"],
    })
    policy.run_local_admin_checks("pw")
    assert findings[0].id == "LA-002"
    assert findings[0].affected_assets == ["DC1", "DC2"]


@pytest.mark.parametrize("group_count", [2, 7])
def test_privileged_summary_omits_member_list(monkeypatch, group_count):
    output = io.StringIO()
    findings = [
        Finding(
            "PRIV-001", "Privileged accounts", "", "",
            evidence_table=EvidenceTable("", (
                "Group", "Users", "Percentage", "Groups", "Computers", "Other", "Reason",
            ), [
                ("Domain Admins", "1", "10.0%", "6", "0", "0", "10% or more enabled users"),
                ("Enterprise Admins", "1", "10.0%", "0", "0", "0",
                 "Membership requires validation"),
            ]),
        ),
    ]
    findings[0].evidence_table.rows.extend(
        (group, "1", "10.0%", "0", "0", "0", "10% or more enabled users")
        for group in privileged_helpers.PRIVILEGED_GROUPS[2:group_count]
    )
    recorded_findings = []
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", recorded_findings.append)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })

    def check(*_args):
        append_captured_evidence([
            CheckEvidence(
                "privileged-enabled-users", [],
                "Target: dc\nSearch response: success; 10 entries returned", "",
            ),
            CheckEvidence("privileged-groups", [], "Group: Domain Admins; members: 7", ""),
            CheckEvidence(
                "privileged-group-review", [],
                "Derived from privileged-groups and privileged-enabled-users LDAP evidence.\n"
                + "\n".join(
                    f"Group: {group}; enabled users: {users}; groups: {groups}; "
                    f"computers: {computers}; other: {other}; review: {reason}"
                    for group, users, _, groups, computers, other, reason
                    in findings[0].evidence_table.rows
                ), "",
            ),
        ])
        return {
            "enabled_users": 10,
            "groups": {
                "Domain Admins": {
                    "member_count": 1, "percentage": 10.0,
                    "members": ["alice", "group1", "group2", "group3", "group4", "group5", "group6"],
                    "group_count": 6, "computer_count": 0, "other_count": 0, "review": True,
                },
                "Enterprise Admins": {"member_count": 1, "percentage": 10.0, "members": ["bob"],
                                      "group_count": 0, "computer_count": 0, "other_count": 0,
                                      "review": True},
            },
        }, findings

    monkeypatch.setattr(privileged, "privileged_excessive_check", check)
    monkeypatch.setattr(privileged, "builtin_accounts_check", lambda *_args: ({
        "administrator": {"enabled": False, "account_name": "administrator"},
        "guest": {"enabled": False, "account_name": "guest"},
    }, []))
    monkeypatch.setattr(privileged, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(privileged, "dcsync_check", lambda *_args: [])
    privileged.run_privileged_group_checks("pw")
    text = output.getvalue()
    assert "Domain Admins" in text and "adminCount" not in text
    assert "Review" in text and "Excessive" not in text
    assert "Accounts Requiring Review" not in text
    assert all(member not in text for member in ("alice", "bob", "stale"))
    assert findings in recorded_findings
    steps = findings[0].screenshot_steps
    assert len(steps) == 1 and len(screenshot_card_image_pages(findings[0])) == 1
    assert steps[0].table is None
    assert "Enabled domain users: 10" in steps[0].output
    assert "Group: Domain Admins\nenabled users: 1\ngroups: 6\ncomputers: 0" in steps[0].output
    assert "review: Membership requires validation" in steps[0].output
    assert steps[0].output.count("Group: ") == min(group_count, 5)
    assert ("(+2 more flagged groups)" in steps[0].output) == (group_count == 7)
    assert len(findings[0].evidence_table.rows) == group_count
    assert not findings[0].commentary_excerpts
    assert not findings[0].technical_details
    page, = screenshot_card_image_pages(findings[0])
    assert '<mark class="screenshot-proof">Domain Admins</mark>' in page
    assert 'class="screenshot-card screenshot-card--probe"' in page


@pytest.mark.parametrize(("admin_enabled", "guest_enabled"), [
    (True, True), (True, False), (False, True),
])
def test_builtin_account_screenshots_show_readable_verified_status(
    monkeypatch, admin_enabled, guest_enabled,
):
    recorded = []
    monkeypatch.setattr(privileged, "console", Console(file=io.StringIO(), width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", recorded.extend)
    monkeypatch.setattr(privileged, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(privileged, "privileged_excessive_check", lambda *_args: ({
        "groups": {
            "Domain Admins": {"member_count": 0, "percentage": 0.0, "members": [],
                              "group_count": 0, "computer_count": 0, "other_count": 0,
                              "review": False},
            "Enterprise Admins": {"member_count": 0, "percentage": 0.0, "members": [],
                                  "group_count": 0, "computer_count": 0, "other_count": 0,
                                  "review": False},
        },
    }, []))
    monkeypatch.setattr(privileged, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(privileged, "dcsync_check", lambda *_args: [])
    from ad_kit.checks import builtin_accounts

    monkeypatch.setattr(builtin_accounts, "domain_sid", lambda *_args: "S-1-5-21-1-2-3")

    def search(*_args):
        append_captured_evidence([CheckEvidence(
            "builtin-account-status", [],
            "Target: dc\nFilter: (objectSid=S-1-5-21-1-2-3-500)\n"
            "Bind response: authenticated as 'user'\nSearch response: success; 2 entries returned",
            "",
        )])
        return {
            "S-1-5-21-1-2-3-500": {
                "samaccountname": [b"RenamedAdmin"],
                "useraccountcontrol": [b"66048" if admin_enabled else b"66050"],
            },
            "S-1-5-21-1-2-3-501": {
                "samaccountname": [b"Guest"],
                "useraccountcontrol": [b"512" if guest_enabled else b"514"],
            },
        }

    monkeypatch.setattr(builtin_accounts, "sid_entries", search)
    privileged.run_privileged_group_checks("password")
    expected = {
        "PRIV-004": ("Administrator", "RenamedAdmin", "500"),
        "PRIV-003": ("Guest", "Guest", "501"),
    }
    assert {finding.id for finding in recorded} == {
        finding_id for finding_id, enabled in (
            ("PRIV-004", admin_enabled), ("PRIV-003", guest_enabled)
        ) if enabled
    }
    for finding in recorded:
        label, name, rid = expected[finding.id]
        assert len(finding.screenshot_steps) == 1
        step = finding.screenshot_steps[0]
        assert step.table is None
        assert f"Account: {label} (RID {rid})" in step.output
        assert f"sAMAccountName: {name}" in step.output
        expected_control = "66048" if finding.id == "PRIV-004" else "512"
        assert f"userAccountControl: {expected_control}" in step.output
        assert "Status: Enabled (ACCOUNTDISABLE flag not set)" in step.output
        assert "Filter:" not in step.output and "password" not in step.output
        assert not finding.technical_details
        sections = format_finding_sections(finding)
        assert sections["Commentary"].index("ACCOUNTDISABLE") < (
            sections["Commentary"].index("**Note**:")
        )
        assert "| Account |" not in sections["Commentary"]
    if admin_enabled and guest_enabled:
        from ad_kit.reporting.results import _fold_builtin_accounts

        combined, = _fold_builtin_accounts(recorded)
        assert "Guest logons" in combined.commentary_note
        assert "administration or recovery" in combined.commentary_note
        assert combined.commentary.count("The operator authenticated") == 1
        assert combined.commentary.count("Active Directory includes built-in") == 1
        assert "`ACCOUNTDISABLE` flag was not set for the accounts `RenamedAdmin` and `Guest`" in (
            combined.commentary
        )
        assert combined.commentary.index("Compromise of the built-in") < (
            combined.commentary.index("An enabled `Guest` account")
        ) < combined.commentary.index("The operator")
        assert combined.evidence_table is None
        assert len(combined.commentary_excerpts) == 2
        combined_text = format_finding_sections(combined)["Commentary"]
        assert (
            "Summaries of the captured LDAP account status for both accounts is listed below:"
            in combined_text
        )
        assert combined_text.count("```text") == 2
        assert "Account: Administrator (RID 500)" in combined_text
        assert "Account: Guest (RID 501)" in combined_text
        assert combined_text.index("The operator") < combined_text.index("```text")
        assert combined_text.count("```text") == 2
        assert combined_text.index("Account: Guest (RID 501)") < combined_text.index("**Note**:")
        page, = screenshot_card_image_pages(combined)
        assert "Account: Guest (RID 501)" in page
        assert "Account: Administrator (RID 500)" in page
        assert "userAccountControl: 512" in page and "userAccountControl: 66048" in page
