import io
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from impacket import nt_errors
from impacket.ldap.ldapasn1 import AddRequest, DelRequest, LDAPMessage, SearchResultEntry
from impacket.smbconnection import SessionError
from pyasn1.codec.ber import encoder
from rich.console import Console

from ad_kit.checks import maq
from ad_kit.commands.checks import policy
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
    observations = []
    monkeypatch.setattr(maq, "record_observation", observations.append)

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
    assert observations == ["machine account quota: 10"]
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


def test_maq_continues_after_unreadable_policy_and_preserves_known_quota(monkeypatch, tmp_path):
    denied = "11111111-2222-3333-4444-555555555555"
    readable = "22222222-2222-3333-4444-555555555555"
    base = "DC=example,DC=test"
    links = "".join(
        f"[LDAP://CN={{{guid}}},CN=Policies,CN=System,{base};0]"
        for guid in (denied, readable)
    )
    rows = [
        _entry(base, {"ms-DS-MachineAccountQuota": "0"}),
        _entry(f"OU=Domain Controllers,{base}", {"gPLink": links}),
    ]
    monkeypatch.setattr(maq, "authenticated_ldap_search", lambda *_args: (rows, "dc"))
    monkeypatch.setattr(maq, "get_evidence_dir", lambda: tmp_path)
    gaps = []
    monkeypatch.setattr(maq, "record_incomplete", lambda *args: gaps.append(args))

    class SMB:
        def login(self, *_args):
            pass

        def getFile(self, _share, path, write):
            if denied in path:
                raise SessionError(nt_errors.STATUS_ACCESS_DENIED)
            assert readable in path
            write("SeMachineAccountPrivilege = *S-1-5-11\n".encode("utf-16le"))

        def close(self):
            pass

    monkeypatch.setattr(maq, "SMBConnection", lambda *_args: SMB())
    assert maq._read_maq("dc", "example.test", "user", "secret") == (
        "0", "Authenticated Users",
    )
    assert len(gaps) == 1 and denied in gaps[0][1]
    assert "Machine account quota: 0" in gaps[0][2]
    evidence = (tmp_path / "maq-policy.txt").read_text(encoding="utf-8")
    assert denied in evidence and readable in evidence
    assert "secret" not in evidence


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


def _response(kind, code):
    message = LDAPMessage()
    message["messageID"] = 1
    response = message["protocolOp"][kind]
    response["resultCode"] = code
    response["matchedDN"] = ""
    response["diagnosticMessage"] = ""
    return [message]


def _probe(monkeypatch, tmp_path, add=0, delete=0, auth_error=None, admin_delete=None, guest=False):
    _seed_secrets(monkeypatch)
    monkeypatch.setattr(maq, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(maq, "verify_ldap_identity", lambda *_args: "u:EXAMPLE\\user")
    warnings, incomplete, requests, connections = [], [], [], []
    monkeypatch.setattr(maq, "warn_test_artifact_remaining", lambda *args: warnings.append(args))
    monkeypatch.setattr(maq, "record_incomplete", lambda *args, **_kwargs: incomplete.append(args))

    class LDAP:
        def __init__(self, *_args, **kwargs):
            assert kwargs["signing"] is True
            self.closed = False
            connections.append(self)

        def login(self, **kwargs):
            self.user = kwargs["user"]

        def sendReceive(self, request):
            requests.append(request)
            message = LDAPMessage()
            message["messageID"] = 1
            message["protocolOp"].setComponentByType(request.getTagSet(), request)
            encoder.encode(message)
            result = add if isinstance(request, AddRequest) else (
                admin_delete if self.user == "admin" and admin_delete is not None else delete
            )
            if isinstance(result, BaseException):
                raise result
            kind = "addResponse" if isinstance(request, AddRequest) else "delResponse"
            return _response(kind, result)

        def close(self):
            self.closed = True

    class SMB:
        def __init__(self, *_args):
            self.closed = False
            connections.append(self)

        def login(self, user, password, domain):
            assert (user, password, domain) == ("ADKIT-AAAA$", "AAAAAAAA", "example.test")
            if auth_error:
                raise auth_error

        def isGuestSession(self):
            return guest

        def close(self):
            self.closed = True

    monkeypatch.setattr(maq, "LDAPConnection", LDAP)
    monkeypatch.setattr(maq, "SMBConnection", SMB)
    return requests, connections, warnings, incomplete


def test_maq_direct_lifecycle_and_redacted_evidence(monkeypatch, tmp_path):
    requests, connections, warnings, _ = _probe(monkeypatch, tmp_path)
    results = maq.maq_check("dc", "user", "standard-secret")
    assert results["machine_created"] and results["machine_authenticated"]
    assert results["machine_deleted"]
    assert results["cleanup_method"] == "Standard User"
    assert [type(request) for request in requests] == [AddRequest, DelRequest]
    assert str(requests[0]["entry"]) == "CN=ADKIT-AAAA,CN=Computers,DC=example,DC=test"
    attrs = {
        str(item["type"]): [v.asOctets() for v in item["vals"]]
        for item in requests[0]["attributes"]
    }
    assert attrs["unicodePwd"] == ['"AAAAAAAA"'.encode("utf-16le")]
    assert attrs["sAMAccountName"] == [b"ADKIT-AAAA$"]
    assert str(requests[1]) == str(requests[0]["entry"])
    assert all(connection.closed for connection in connections)
    assert not warnings
    for path in tmp_path.iterdir():
        evidence = path.read_text(encoding="utf-8")
        assert "standard-secret" not in evidence and "AAAAAAAA" not in evidence


def test_maq_reports_steps_when_operations_are_attempted(monkeypatch, tmp_path):
    requests, _, _, _ = _probe(monkeypatch, tmp_path)
    steps = []

    def report(step):
        steps.append((step, len(requests)))

    maq.maq_check("dc", "user", "standard-secret", report)
    assert steps == [(1, 0), (2, 0), (3, 1), (4, 1)]

    _probe(monkeypatch, tmp_path, add=50)
    steps = []
    maq.maq_check("dc", "user", "standard-secret", steps.append)
    assert steps == [1, 2]

    monkeypatch.setattr(maq, "_read_maq", lambda *_args: ("0", "Unknown"))
    steps = []
    maq.maq_check("dc", "user", "standard-secret", steps.append)
    assert steps == [1]


@pytest.mark.parametrize("delete", [0, OSError("connection lost")])
def test_maq_progress_interruption_cannot_prevent_cleanup(monkeypatch, tmp_path, delete):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, delete=delete)

    def interrupt(step):
        if step == 4:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        maq.maq_check("dc", "user", "standard-secret", interrupt)
    assert [type(request) for request in requests] == [AddRequest, DelRequest]
    expected = [("machine account", "ADKIT-AAAA$", "maq-create-machine")] if delete else []
    assert warnings == expected


def test_maq_denied_or_existing_account_is_never_deleted(monkeypatch, tmp_path):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, add=50)
    result = maq.maq_check("dc", "user", "standard-secret")
    assert not result["machine_created"] and len(requests) == 1
    assert not warnings

    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, add=68)
    with pytest.raises(CheckExecutionError, match="entryAlreadyExists"):
        maq.maq_check("dc", "user", "standard-secret")
    assert len(requests) == 1 and not warnings


def test_maq_uncertain_creation_warns_without_deleting(monkeypatch, tmp_path):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, add=OSError("connection lost"))
    with pytest.raises(CheckExecutionError, match="connection lost"):
        maq.maq_check("dc", "user", "standard-secret")
    assert len(requests) == 1
    assert warnings == [("machine account", "ADKIT-AAAA$", "maq-create-machine")]


def test_maq_interrupted_creation_warns_without_deleting(monkeypatch, tmp_path):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, add=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        maq.maq_check("dc", "user", "standard-secret")
    assert len(requests) == 1
    assert warnings == [("machine account", "ADKIT-AAAA$", "maq-create-machine")]
    assert (tmp_path / "maq-create-machine.txt").exists()


def test_maq_refuses_unverified_ldap_identity(monkeypatch, tmp_path):
    requests, connections, warnings, _ = _probe(monkeypatch, tmp_path)

    def reject_identity(*_args):
        raise ValueError("LDAP did not confirm the requested authenticated identity.")

    monkeypatch.setattr(maq, "verify_ldap_identity", reject_identity)
    with pytest.raises(CheckExecutionError, match="did not confirm"):
        maq.maq_check("dc", "user", "standard-secret")
    assert not requests and not warnings and all(connection.closed for connection in connections)


def test_maq_auth_failure_still_attempts_cleanup(monkeypatch, tmp_path):
    requests, _, warnings, incomplete = _probe(
        monkeypatch, tmp_path, auth_error=OSError("SMB unavailable")
    )
    results = maq.maq_check("dc", "user", "standard-secret")
    assert results["machine_created"] and not results["machine_authenticated"]
    assert results["machine_deleted"] and len(requests) == 2
    assert incomplete and not warnings


def test_maq_guest_session_is_not_machine_authentication(monkeypatch, tmp_path):
    requests, _, _, incomplete = _probe(monkeypatch, tmp_path, guest=True)
    results = maq.maq_check("dc", "user", "standard-secret")
    assert not results["machine_authenticated"] and results["machine_deleted"]
    assert len(requests) == 2 and "guest session" in incomplete[0][2]


def test_maq_interrupted_auth_still_attempts_cleanup(monkeypatch, tmp_path):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, auth_error=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        maq.maq_check("dc", "user", "standard-secret")
    assert len(requests) == 2 and not warnings


@pytest.mark.parametrize(
    ("auth_error", "delete"),
    [(KeyboardInterrupt(), 50), (None, KeyboardInterrupt())],
)
def test_maq_interruption_warns_if_cleanup_unconfirmed(monkeypatch, tmp_path, auth_error, delete):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, auth_error=auth_error, delete=delete)
    with pytest.raises(KeyboardInterrupt):
        maq.maq_check("dc", "user", "standard-secret")
    assert len(requests) == 2
    assert warnings == [("machine account", "ADKIT-AAAA$", "maq-create-machine")]


def test_maq_admin_retry_uses_direct_ldap_and_captures_evidence(monkeypatch, tmp_path):
    requests, _, _, _ = _probe(monkeypatch, tmp_path, delete=50, admin_delete=0)
    output = io.StringIO()
    monkeypatch.setattr(policy, "console", Console(file=output, width=160))
    monkeypatch.setattr(policy, "print_section", lambda title: print(title, file=output))
    monkeypatch.setattr(policy, "require_session", lambda: {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
    })
    monkeypatch.setattr(policy, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(policy.typer, "confirm", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(policy, "authenticate_domain_admin", lambda: ("admin", "admin-secret"))
    warnings = []
    monkeypatch.setattr(policy, "warn_test_artifact_remaining", lambda *args: warnings.append(args))
    findings = []
    monkeypatch.setattr(policy, "record_findings", findings.extend)
    policy.run_maq_checks("standard-secret")
    assert [type(request) for request in requests] == [AddRequest, DelRequest, DelRequest]
    assert "Domain Administrator" in output.getvalue()
    assert "insufficientAccessRights" in output.getvalue()
    assert "LDAP result: success" in output.getvalue()
    text = output.getvalue()
    assert text.count("Target DC: dc") == 1
    assert "Distinguished name:" not in text
    assert "Account: ADKIT-AAAA$" in text
    headings = [
        "2. Creating a machine account",
        "3. Authenticating as the machine account via SMB",
        "4. Removing the machine account as standard user",
        "5. Removing the machine account as Domain Administrator",
    ]
    assert [text.index(heading) for heading in headings] == sorted(
        text.index(heading) for heading in headings
    )
    assert not warnings
    assert "standard-secret" not in output.getvalue() and "admin-secret" not in output.getvalue()
    assert "AAAAAAAA" not in output.getvalue()
    evidence = (tmp_path / "maq-delete-machine-da.txt").read_text(encoding="utf-8")
    assert "success" in evidence and "Distinguished name:" in evidence and "Target: dc" in evidence
    assert any(
        "could not be achieved due to insufficient permissions" in item.introduction
        for item in findings[0].commentary_excerpts
    )
    assert any(
        "Therefore, the machine account was removed using a Domain Administrator"
        in item.introduction for item in findings[0].commentary_excerpts
    )


@pytest.mark.parametrize("delete", [50, OSError("connection lost")])
def test_maq_unconfirmed_cleanup_requires_admin(monkeypatch, tmp_path, delete):
    requests, _, warnings, _ = _probe(monkeypatch, tmp_path, delete=delete)
    results = maq.maq_check("dc", "user", "standard-secret")
    assert len(requests) == 2 and not results["machine_deleted"]
    assert results["cleanup_method"] == "Domain Admin Required"
    assert not warnings