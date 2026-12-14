from contextlib import nullcontext

import pytest
from impacket.ldap.ldap import LDAPConnection, LDAPSearchError, LDAPSessionError
from impacket.ldap.ldapasn1 import (
    ExtendedResponse,
    LDAPMessage,
    SearchResultDone,
    SearchResultEntry,
    SearchResultReference,
    SimplePagedResultsControl,
)
from pyasn1.codec.ber import encoder

from ad_kit.checks import ldap, password_not_required, passwords, tombstone
from ad_kit.commands.checks import policy
from ad_kit.core.checks import CheckEvidence, capture_check_evidence
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.reporting import html, json


def entry(name, flags):
    row = SearchResultEntry()
    row["objectName"] = f"CN={name},DC=example,DC=test"
    for index, (key, value) in enumerate((
        ("sAMAccountName", name),
        ("userAccountControl", str(flags)),
    )):
        attribute = row["attributes"].getComponentType().clone()
        attribute["type"] = key
        attribute["vals"].setComponentByPosition(0, value.encode())
        row["attributes"].setComponentByPosition(index, attribute)
    return row


def directory_entry(dn, values):
    row = SearchResultEntry()
    row["objectName"] = dn
    for index, (key, items) in enumerate(values.items()):
        attribute = row["attributes"].getComponentType().clone()
        attribute["type"] = key
        for value_index, value in enumerate(items):
            attribute["vals"].setComponentByPosition(value_index, value)
        row["attributes"].setComponentByPosition(index, attribute)
    return row


def identity_response(identity):
    response = ExtendedResponse()
    response["resultCode"] = 0
    response["matchedDN"] = ""
    response["diagnosticMessage"] = ""
    if identity is not None:
        response["responseValue"] = identity.encode()
    message = LDAPMessage()
    message["messageID"] = 1
    message["protocolOp"].setComponentByType(response.getTagSet(), response)
    return [message]


class Connection:
    def __init__(self, rows=(), identity="u:EXAMPLE\\user", error=None):
        self.rows = rows
        self.identity = identity
        self.error = error
        self.closed = False

    def login(self, **kwargs):
        self.login_args = kwargs

    def sendReceive(self, request):
        assert str(request["requestName"]) == "1.3.6.1.4.1.4203.1.11.3"
        return identity_response(self.identity)

    def search(self, **kwargs):
        self.search_args = kwargs
        if self.error:
            raise self.error
        return self.rows

    def close(self):
        self.closed = True


@pytest.mark.parametrize(("check", "flag", "name", "finding"), [
    (password_not_required.password_not_required_check, 32, "password-not-required", "PASS-002"),
])
def test_direct_password_queries_preserve_findings_and_evidence(
    monkeypatch, tmp_path, check, flag, name, finding
):
    connection = Connection(rows=[
        entry("zoe", flag | 512), entry("alice", flag | 512),
        entry("disabled", flag | 514), entry("COMPUTER$", flag | 512),
    ])
    opened = []

    def connect(url, **kwargs):
        opened.append((url, kwargs))
        return connection

    monkeypatch.setattr(passwords, "LDAPConnection", connect)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with capture_check_evidence() as captured:
        result, findings = check("192.0.2.1", "user", "fake-secret", "example.test")

    assert result == {"accounts": ["alice", "zoe"], "account_count": 2}
    assert [item.id for item in findings] == [finding]
    commentary = " ".join(findings[0].commentary.split())
    note = " ".join(findings[0].commentary_note.split())
    assert "`userAccountControl` (UAC)" in commentary
    assert "shorter than the configured minimum, or even a blank password" in commentary
    assert "Accounts with names ending in `$`" not in commentary
    assert "machine account passwords are typically managed by the operating system" not in commentary
    assert "The returned account names and flags identified" not in commentary
    assert "Accounts with names ending in `$`" in note
    assert "does not establish the length of an account's current password" in note
    assert "whether it can authenticate with a blank password" in note
    assert findings[0].evidence_in_commentary
    assert findings[0].evidence_table is not None
    assert findings[0].evidence_table.rows == [("alice",), ("zoe",)]
    assert findings[0].evidence == []
    assert opened == [("ldap://example.test", {
        "baseDN": "DC=example,DC=test", "dstIp": "192.0.2.1",
    })]
    assert connection.login_args == {
        "user": "user", "password": "fake-secret", "domain": "example.test",
    }
    search = connection.search_args
    assert f"1.2.840.113556.1.4.803:={flag}" in search["searchFilter"]
    assert search["searchFilter"] == f"(userAccountControl:1.2.840.113556.1.4.803:={flag})"
    assert search["attributes"] == ["sAMAccountName", "userAccountControl"]
    page, scope = search["searchControls"]
    assert str(page["controlType"]) == "1.2.840.113556.1.4.319"
    assert bool(page["criticality"])
    assert str(scope["controlType"]) == "1.2.840.113556.1.4.1339"
    assert bool(scope["criticality"])
    assert scope["controlValue"].asOctets() == b""
    assert connection.closed
    output = (tmp_path / f"{name}.txt").read_text(encoding="utf-8")
    assert "'alice'" in output and "'zoe'" in output
    assert "disabled" not in output and "COMPUTER$" not in output
    assert "fake-secret" not in output
    assert len(captured) == 1 and captured[0].command == []


@pytest.mark.parametrize(("accounts", "introduction"), [
    (
        ["alice"],
        "The following enabled account had the `PASSWD_NOTREQD` flag set:",
    ),
    (
        ["alice", "zoe"],
        "The following enabled accounts had the `PASSWD_NOTREQD` flag set:",
    ),
])
def test_password_not_required_evidence_intro_matches_account_count(
    monkeypatch, accounts, introduction
):
    monkeypatch.setattr(
        password_not_required,
        "query_password_flag_accounts",
        lambda *_args: accounts,
    )
    _, findings = password_not_required.password_not_required_check(
        "dc", "user", "password", "example.test",
    )

    assert findings[0].evidence_table is not None
    assert findings[0].evidence_table.introduction == introduction


@pytest.mark.parametrize("count", [1, 5, 6, 12])
@pytest.mark.parametrize("privileged", [False, True])
def test_password_not_required_screenshot_limits_accounts_only(
    monkeypatch, tmp_path, count, privileged,
):
    accounts = [f"user{i:02}" for i in range(count)]
    connection = Connection(rows=[entry(account, 32 | 512) for account in accounts])
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    memberships = {accounts[-1]: ["Domain Admins"]} if privileged else {}
    monkeypatch.setattr(policy, "get_account_privileged_groups", lambda *_args: memberships)
    findings = []
    monkeypatch.setattr(policy, "record_findings", findings.extend)

    policy.run_password_not_required_checks("secret")

    finding = findings[0]
    assert finding.id == "PASS-002"
    assert finding.evidence_table is not None
    ordered = [accounts[-1], *accounts[:-1]] if privileged else accounts
    expected_rows = [
        (account, "Domain Admins" if account == accounts[-1] else "-")
        if privileged else (account,)
        for account in ordered
    ]
    assert finding.evidence_table.rows == expected_rows
    step = finding.screenshot_steps[0]
    assert not finding.commentary_excerpts
    assert "Accounts with names ending in `$`" in " ".join(
        finding.commentary_note.split()
    )
    description = json.integration_finding(finding)["description"]
    assert "**Note**: The flag does not establish" in description
    assert description.count("Accounts with names ending in `$`") == 1
    assert "The returned account names and flags identified" not in description
    assert "secret" not in step.output
    assert step.table is None and step.wide and not step.wrap
    assert not step.highlighted_rows
    assert step.output.count("Account: ") == min(5, count)
    assert [
        line.removeprefix("Account: ") for line in step.output.splitlines()
        if line.startswith("Account: ")
    ] == ordered[:5]
    assert not finding.technical_details
    assert "Filter:" not in step.output and "Search response:" not in step.output
    assert (f"(+{count - 5} more " in step.output) is (count > 5)
    saved = (tmp_path / "password-not-required.txt").read_text(encoding="utf-8")
    assert all(f"  '{account}'" in saved for account in accounts)
    assert "(+" not in saved


def test_password_account_evidence_redacts_values_in_table_and_details():
    finding = Finding("PASS-002", "Title", "Commentary", "Fix")
    finding.evidence_table = EvidenceTable(
        "", ("Enabled account", "Privileged Group"), [("secret-user", "Unknown")],
    )
    evidence = [CheckEvidence(
        "password-not-required", [],
        "Bind response: authenticated as 'u:EXAMPLE\\\\secret-user'\n"
        "Filter: (name=secret-user)\nSearch response: success; 1 enabled user accounts returned",
        "Error containing secret",
    )]

    policy._password_account_screenshot(
        finding, "password-not-required", "Accounts", "PASSWD_NOTREQD set",
        evidence, "secret-dc", "secret",
    )

    step = finding.screenshot_steps[0]
    assert step.table is None
    assert "Account: [REDACTED]-user" in step.output
    assert "secret" not in step.output + finding.commentary_note
    assert "Error containing [REDACTED]" in finding.commentary_note
    assert not finding.technical_details
    assert '<mark class="screenshot-proof">Unknown</mark>' not in html.render_html([finding])


@pytest.mark.parametrize(("check", "status"), [
    ("Password not required", "PASSWD_NOTREQD set"),
])
def test_password_account_table_matches_stdout_account_details(monkeypatch, check, status):
    module = password_not_required
    monkeypatch.setattr(module, "query_password_flag_accounts", lambda *_args: ["alice", "bob"])
    checker = getattr(module, f"{check.lower().replace(' ', '_')}_check")
    _, findings = checker("dc", "user", "password", "example.test")
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy, "get_account_privileged_groups", lambda *_args: {
        "alice": ["Domain Admins"],
    })

    policy._password_account_groups(
        check, "dc", "user", "password", ["alice", "bob"], findings
    )

    table = findings[0].evidence_table
    assert table is not None
    assert table.columns == ("Enabled Account", "Privileged Group")
    assert table.rows == [
        ("alice", "Domain Admins"),
        ("bob", "-"),
    ]
    if check == "Password not required":
        assert table.list_items() == ["alice (Domain Admins)", "bob"]
        assert table.list_pairs
        assert "<li>alice (Domain Admins)</li>" in html._evidence_table(table)


def test_password_not_required_shows_all_accounts_when_membership_is_unknown(monkeypatch):
    accounts = [f"user{i:02}" for i in range(12)]
    monkeypatch.setattr(
        password_not_required, "query_password_flag_accounts", lambda *_args: accounts
    )
    _, findings = password_not_required.password_not_required_check(
        "dc", "user", "password", "example.test"
    )
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(
        policy, "get_account_privileged_groups",
        lambda *_args: (_ for _ in ()).throw(CheckExecutionError("lookup", [], stderr="failed")),
    )
    incomplete = []
    monkeypatch.setattr(policy, "record_incomplete", lambda *args: incomplete.append(args))

    policy._password_account_groups("Password not required", "dc", "user", "password", accounts, findings)

    table = findings[0].evidence_table
    assert table is not None
    assert table.display_limit is None and not table.omission_note
    assert table.rows == [(account, "Unknown") for account in accounts]
    assert incomplete


def test_password_not_required_has_no_finding_for_an_empty_result(monkeypatch):
    monkeypatch.setattr(password_not_required, "query_password_flag_accounts", lambda *_args: [])
    result, findings = password_not_required.password_not_required_check(
        "dc", "user", "password", "example.test",
    )
    assert result == {"accounts": [], "account_count": 0}
    assert not findings


@pytest.mark.parametrize("flag", [32])
def test_empty_authenticated_search_is_a_valid_result(monkeypatch, tmp_path, flag):
    connection = Connection()
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    assert passwords.query_password_flag_accounts(
        "flag", "dc", "example.test", "user", "password", flag
    ) == []
    assert connection.closed
    assert "0 enabled user accounts returned" in (tmp_path / "flag.txt").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("identity", [None, "", "u:EXAMPLE\\Guest", "dn:CN=user"])
def test_unverified_or_wrong_identity_is_incomplete(monkeypatch, tmp_path, identity):
    connection = Connection(identity=identity)
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="identity"):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert not hasattr(connection, "search_args")
    assert connection.closed
    assert "Error:" in (tmp_path / "flag.txt").read_text(encoding="utf-8")


def test_search_failure_is_not_an_empty_result_and_redacts_password(monkeypatch, tmp_path):
    connection = Connection(error=LDAPSearchError(
        errorString="failed with fake-secret", answers=[entry("partial", 32)]
    ))
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError) as error, capture_check_evidence() as captured:
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "fake-secret", 32
        )
    assert "fake-secret" not in str(error.value)
    assert "[REDACTED]" in str(error.value)
    assert "fake-secret" not in captured[0].stdout
    assert "partial" not in captured[0].stdout
    assert connection.closed


@pytest.mark.parametrize("row", [
    entry("", 32), entry("alice", 0), entry("alice", 65536), entry("alice", -1),
    entry("alice", 0x100000020),
])
def test_inconsistent_ldap_results_are_not_silently_discarded(monkeypatch, tmp_path, row):
    connection = Connection(rows=[row])
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert connection.closed


def test_referral_is_not_silently_discarded(monkeypatch, tmp_path):
    referral = SearchResultReference()
    referral.setComponentByPosition(0, "ldap://other.example.test/DC=other,DC=example,DC=test")
    connection = Connection(rows=[referral])
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="referral"):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert connection.closed


def test_unsupported_domain_scope_control_is_incomplete(monkeypatch, tmp_path):
    connection = Connection(error=LDAPSearchError(errorString="unavailableCriticalExtension"))
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="unavailableCriticalExtension"):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert connection.closed


def test_domain_scope_and_paged_control_work_together(monkeypatch, tmp_path):
    connection = LDAPConnection.__new__(LDAPConnection)
    connection._baseDN = "DC=example,DC=test"
    connection.login = lambda **_kwargs: None
    connection.close = lambda: None
    cookies = []

    def send_receive(request, controls=None):
        if controls is None:
            return identity_response("u:EXAMPLE\\user")
        message = LDAPMessage()
        message["messageID"] = 1
        message["protocolOp"].setComponentByType(request.getTagSet(), request)
        message["controls"].setComponents(*controls)
        encoder.encode(message)
        cookies.append(bytes(controls[0].getCookie()))
        assert str(controls[1]["controlType"]) == "1.2.840.113556.1.4.1339"
        row = LDAPMessage()
        row["messageID"] = 1
        result = entry("alice" if len(cookies) == 1 else "bob", 32)
        row["protocolOp"].setComponentByType(result.getTagSet(), result)
        done = SearchResultDone()
        done["resultCode"] = 0
        done["matchedDN"] = ""
        done["diagnosticMessage"] = ""
        response = LDAPMessage()
        response["messageID"] = 1
        response["protocolOp"].setComponentByType(done.getTagSet(), done)
        response["controls"].setComponents(
            SimplePagedResultsControl(cookie=b"next" if len(cookies) == 1 else b"")
        )
        return [row, response]

    connection.sendReceive = send_receive
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    assert passwords.query_password_flag_accounts(
        "flag", "dc", "example.test", "user", "password", 32
    ) == ["alice", "bob"]
    assert cookies == [b"", b"next"]


def test_duplicate_ldap_attribute_is_incomplete(monkeypatch, tmp_path):
    row = entry("alice", 32)
    row["attributes"].setComponentByPosition(2, row["attributes"][0])
    connection = Connection(rows=[row])
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="duplicate"):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert connection.closed


def test_missing_ldap_attribute_is_incomplete(monkeypatch, tmp_path):
    row = SearchResultEntry()
    row["objectName"] = "CN=alice,DC=example,DC=test"
    row["attributes"].clear()
    connection = Connection(rows=[row])
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="unique name and flags"):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert connection.closed


def test_ldap_bind_failure_is_recorded_and_closes(monkeypatch, tmp_path):
    connection = Connection()
    connection.login = lambda **_kwargs: (_ for _ in ()).throw(
        LDAPSessionError(errorString="invalidCredentials")
    )
    monkeypatch.setattr(passwords, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(passwords, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="invalidCredentials"):
        passwords.query_password_flag_accounts(
            "flag", "dc", "example.test", "user", "password", 32
        )
    assert connection.closed


def test_authenticated_query_records_actual_ldap_evidence(monkeypatch, tmp_path):
    row = directory_entry("CN=alice,DC=example,DC=test", {
        "sAMAccountName": [b"alice"], "info": [b"credential: example fake-secret"],
    })
    connection = Connection(rows=[row])
    monkeypatch.setattr(ldap, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    with capture_check_evidence() as captured:
        rows, hostname = ldap.authenticated_ldap_search(
            "info", "dc", "example.test", "user", "fake-secret",
            "(info=*)", ["sAMAccountName", "info"],
        )
    assert rows == [row] and hostname == "dc"
    controls = connection.search_args["searchControls"]
    assert [str(control["controlType"]) for control in controls] == [
        "1.2.840.113556.1.4.319", "1.2.840.113556.1.4.1339",
    ]
    assert "credential: example" in captured[0].stdout
    assert "fake-secret" not in captured[0].stdout
    assert "[REDACTED]" in captured[0].stdout
    assert captured[0].command == []
    assert connection.closed


@pytest.mark.parametrize("failure", [
    Connection(identity=None),
    Connection(error=LDAPSearchError(error=4, errorString="sizeLimitExceeded")),
])
def test_authenticated_query_rejects_unverified_or_partial_results(monkeypatch, tmp_path, failure):
    monkeypatch.setattr(ldap, "LDAPConnection", lambda *_args, **_kwargs: failure)
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError):
        ldap.authenticated_ldap_search(
            "info", "dc", "example.test", "user", "fake-secret",
            "(info=*)", ["sAMAccountName", "info"],
        )
    assert failure.closed
    assert "Error:" in (tmp_path / "info.txt").read_text(encoding="utf-8")


def test_authenticated_query_does_not_discard_referrals(monkeypatch, tmp_path):
    referral = SearchResultReference()
    referral.setComponentByPosition(0, "ldap://other.example.test/DC=other,DC=example,DC=test")
    connection = Connection(rows=[referral])
    monkeypatch.setattr(ldap, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    with pytest.raises(CheckExecutionError, match="SearchResultReference"):
        ldap.authenticated_ldap_search(
            "info", "dc", "example.test", "user", "password",
            "(info=*)", ["sAMAccountName", "info"],
        )
    assert connection.closed


def test_tombstone_query_uses_show_deleted_and_preserves_counts(monkeypatch, tmp_path):
    root = directory_entry("", {"dnsHostName": [b"DC01.example.test"]})
    container = directory_entry("CN=Deleted Objects,DC=example,DC=test", {})
    named = directory_entry("CN=one,DC=example,DC=test", {"sAMAccountName": [b"one"]})
    unnamed = directory_entry("CN=two,DC=example,DC=test", {})

    class DeletedConnection(Connection):
        def search(self, **kwargs):
            if kwargs["searchBase"] == "":
                return [root]
            self.search_args = kwargs
            return [container, named, unnamed]

    connection = DeletedConnection()
    monkeypatch.setattr(ldap, "LDAPConnection", lambda *_args, **_kwargs: connection)
    monkeypatch.setattr(ldap, "get_evidence_dir", lambda: tmp_path)
    result = tombstone.tombstone_check("dc", "user", "fake-secret", "example.test")
    assert result == {
        "dc_hostname": "DC01", "deleted_objects": 2,
        "sam_account_names": ["one"], "status": "Enumerated",
    }
    search = connection.search_args
    assert search["searchBase"] == "CN=Deleted Objects,DC=example,DC=test"
    assert search["searchFilter"] == "(isDeleted=TRUE)"
    assert [str(control["controlType"]) for control in search["searchControls"]] == [
        "1.2.840.113556.1.4.319", "1.2.840.113556.1.4.1339", "1.2.840.113556.1.4.417",
    ]
    assert "fake-secret" not in (tmp_path / "tombstone-dc.txt").read_text(encoding="utf-8")
    assert connection.closed


@pytest.mark.parametrize(("code", "stage", "status"), [
    (32, "search", "Container not found"),
    (50, "search", "Access denied"),
    (32, "RootDSE", None),
    (4, "search", None),
])
def test_tombstone_distinguishes_denial_from_incomplete(monkeypatch, code, stage, status):
    def failed(*_args, **_kwargs):
        raise ldap.LDAPQueryError("tombstone", "failed", code, stage, "DC01")

    monkeypatch.setattr(tombstone, "authenticated_ldap_search", failed)
    if status is None:
        with pytest.raises(CheckExecutionError):
            tombstone.tombstone_check("dc", "user", "password", "example.test")
    else:
        result = tombstone.tombstone_check("dc", "user", "password", "example.test")
        assert result["dc_hostname"] == "DC01" and result["status"] == status
        assert result["deleted_objects"] is None


@pytest.mark.parametrize(("rows", "count", "status"), [
    ([], None, "Container not found"),
    ([directory_entry("CN=Deleted Objects,DC=example,DC=test", {})], 0, "No deleted objects"),
])
def test_tombstone_empty_result_cases(monkeypatch, rows, count, status):
    monkeypatch.setattr(tombstone, "authenticated_ldap_search", lambda *_args, **_kwargs: (
        rows, "DC01"
    ))
    result = tombstone.tombstone_check("dc", "user", "password", "example.test")
    assert result["deleted_objects"] == count and result["status"] == status
