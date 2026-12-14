import io
from contextlib import nullcontext

import pytest
from rich.console import Console

from ad_kit.checks import dcsync
from ad_kit.commands.checks import privileged
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.exceptions import ADKitError, CheckExecutionError
from ad_kit.reporting.html import render_html
from ad_kit.reporting.markdown import format_finding_sections

DOMAIN_SID = "S-1-5-21-1-2-3"
RIGHTS = dcsync.DCSYNC_RIGHTS


def _account_entry(account_type=805306368, uac=512):
    attributes = {"samaccounttype": [str(account_type).encode()]}
    if uac is not None:
        attributes["useraccountcontrol"] = [str(uac).encode()]
    return attributes


def _ace(
    index: int,
    guid: str,
    trustee: str,
    sid: str,
) -> str:
    return f"""[*] ACE[{index}] info
[*]     ACE Type                  : ACCESS_ALLOWED_OBJECT_ACE
[*]     Access mask               : ControlAccess (0x100)
[*]     Flags                     : ACE_OBJECT_TYPE_PRESENT
[*]     Object type (GUID)        : {RIGHTS[guid]} ({guid})
[*]     Trustee (SID)             : {trustee} ({sid})
"""


def _full_control_ace(index, name, sid, mask, *, ace_type="ACCESS_ALLOWED_ACE",
                      ace_flags="None", object_type=""):
    return f"""[*] ACE[{index}] info
[*]     ACE Type                  : {ace_type}
[*]     ACE flags                 : {ace_flags}
[*]     Access mask               : FullControl ({mask})
{object_type}[*]     Trustee (SID)             : {name} ({sid})
"""


def test_dcsync_detects_domain_generic_all_and_ignores_scoped_or_inapplicable_aces():
    first = f"{DOMAIN_SID}-2001"
    second = f"{DOMAIN_SID}-2002"
    output = "".join([
        _full_control_ace(0, "mapped", first, "0xf01ff"),
        _full_control_ace(1, "generic", second, "0x10000000"),
        _full_control_ace(2, "denied", f"{DOMAIN_SID}-2003", "0xf01ff",
                          ace_type="ACCESS_DENIED_ACE"),
        _full_control_ace(3, "inherit_only", f"{DOMAIN_SID}-2004", "0xf01ff",
                          ace_flags="INHERIT_ONLY_ACE"),
        _full_control_ace(
            4, "scoped", f"{DOMAIN_SID}-2005", "0xf01ff",
            ace_type="ACCESS_ALLOWED_OBJECT_ACE",
            object_type=(
                "[*]     Flags                     : ACE_OBJECT_TYPE_PRESENT\n"
                "[*]     Object type (GUID)        : Other (11111111-1111-1111-1111-111111111111)\n"
            ),
        ),
        _full_control_ace(5, "partial_mask", f"{DOMAIN_SID}-2006", "0x100"),
        _ace(6, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "mapped", first),
        _ace(7, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "wrong_mask", second)
        .replace("ControlAccess (0x100)", "ReadProperty (0x10)"),
    ])
    trustees = dcsync._parse_dcsync_aces(output)
    assert [trustee["name"] for trustee in trustees] == ["generic", "mapped"]
    assert all(trustee["complete"] for trustee in trustees)
    assert trustees[0]["rights"] == ["GenericAll"]
    assert trustees[1]["rights"] == ["GenericAll", "DS-Replication-Get-Changes"]

    finding = dcsync.dcsync_findings(trustees, operator="tester")[0]
    assert "core DCSync right set" in finding.commentary
    assert "- Remove unnecessary `GenericAll` permissions" in finding.remediation
    assert "`GenericAll` on the domain naming context" in finding.evidence_table.introduction
    assert finding.evidence_introduction == ""
    assert finding.evidence_table.columns == ("Principal",)
    assert finding.evidence_table.rows == [
        (f"generic ({second}) (GenericAll)",),
        (f"mapped ({first}) (GenericAll)",),
    ]
    assert f"`{first}`" in finding.commentary_note
    assert f"`{second}`" in finding.commentary_note


def test_dcsync_distinguishes_generic_all_from_explicit_replication_rights():
    user_sid = f"{DOMAIN_SID}-2010"
    trustees = dcsync._parse_dcsync_aces(
        _full_control_ace(0, "full", f"{DOMAIN_SID}-2000", "0xf01ff")
        + _ace(1, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "replicator", user_sid)
        + _ace(2, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "replicator", user_sid)
    )
    finding = dcsync.dcsync_findings(trustees, operator="tester")[0]
    assert finding.evidence_table.rows == [
        (f"full ({DOMAIN_SID}-2000) (GenericAll)",),
        (f"replicator ({user_sid})",),
    ]
    trustees = dcsync._parse_dcsync_aces(
        _full_control_ace(0, "replicator", user_sid, "0xf01ff")
        + _ace(1, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "replicator", user_sid)
        + _ace(2, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "replicator", user_sid)
    )
    assert dcsync.dcsync_findings(trustees, operator="tester")[0].evidence_table.rows == [
        (f"replicator ({user_sid}) (GenericAll)",),
    ]


def test_dcsync_unknown_principals_are_a_list_with_status_caveat():
    trustees = [
        {"name": "UNKNOWN", "sid": f"{DOMAIN_SID}-{rid}", "rights": [
            "DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All",
        ], "complete": True, "account_status": "unknown"}
        for rid in (21621, 33979)
    ]
    finding = dcsync.dcsync_findings(trustees, operator="tester")[0]
    markdown = format_finding_sections(finding)["Commentary"]
    assert (
        "The following principals were found to have the complete core DCSync right set:\n\n"
        f"- UNKNOWN ({DOMAIN_SID}-21621)\n"
        f"- UNKNOWN ({DOMAIN_SID}-33979)"
    ) in markdown
    assert f"Account status could not be verified for: `{DOMAIN_SID}-21621`" in markdown
    report = render_html([finding])
    assert f"<li>UNKNOWN ({DOMAIN_SID}-21621)</li>" in report
    assert "<th>Trustee</th>" not in report


def test_dcsync_checks_full_domain_dacl_and_excludes_default_generic_all(monkeypatch):
    domain_admin = f"{DOMAIN_SID}-512"
    user_sid = f"{DOMAIN_SID}-2000"
    output = (
        _full_control_ace(0, "DOMAIN ADMINS", domain_admin, "0xf01ff")
        + _full_control_ace(
            1, "operator", user_sid, "0x10000000",
            ace_type="ACCESS_ALLOWED_OBJECT_ACE", ace_flags="INHERITED_ACE",
            object_type="[*]     Flags                     : None\n",
        )
    )
    calls = []

    def run(name, command, sensitive_values):
        calls.append((name, command))
        if name == "dcsync-rights":
            return output
        pytest.fail(f"Unexpected command: {name}")

    monkeypatch.setattr(dcsync, "run_check", run)
    monkeypatch.setattr(dcsync, "domain_sid", lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(dcsync, "sid_entries", lambda *_args: {user_sid: _account_entry()})
    trustees = dcsync.dcsync_check("dc", "example.test", "user", "password", set(), [])
    assert trustees == [
        {"name": "operator", "sid": user_sid, "rights": ["GenericAll"], "complete": True,
         "account_status": "enabled"}
    ]
    assert calls[0][1][calls[0][1].index("-action") + 1] == "read"
    assert calls[0][1][calls[0][1].index("-target-sid") + 1] == DOMAIN_SID


def test_dcsync_rejects_malformed_scoped_full_control():
    output = _full_control_ace(
        0, "scoped", f"{DOMAIN_SID}-2000", "0xf01ff",
        ace_type="ACCESS_ALLOWED_OBJECT_ACE",
        object_type="[*]     Flags : ACE_OBJECT_TYPE_PRESENT\n",
    )
    with pytest.raises(RuntimeError, match="object type"):
        dcsync._parse_dcsync_aces(output)


def test_dcsync_check_reports_unexpected_trustees_and_excludes_defaults(
    monkeypatch,
):
    aces = [
        (0, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "MARA_DANIEL", f"{DOMAIN_SID}-2806"),
        (1, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "MARA_DANIEL", f"{DOMAIN_SID}-2806"),
        (2, "89e95b76-444d-4c62-991a-0facbeda640c", "MARA_DANIEL", f"{DOMAIN_SID}-2806"),
        (3, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "DOMAIN ADMINS", f"{DOMAIN_SID}-512"),
        (4, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "ENTERPRISE ADMINS", f"{DOMAIN_SID}-519"),
        (5, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "DOMAIN CONTROLLERS", f"{DOMAIN_SID}-516"),
        (6, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "ENTERPRISE DOMAIN CONTROLLERS", "S-1-5-9"),
        (7, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "MARA_DA", f"{DOMAIN_SID}-2807"),
        (8, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "DC01$", f"{DOMAIN_SID}-1001"),
        (9, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "PARTIAL_USER", f"{DOMAIN_SID}-2808"),
    ]
    output = "".join(_ace(index, guid, name, sid) for index, guid, name, sid in aces)
    commands = []

    def fake_run_check(name, command, sensitive_values):
        commands.append((name, command, sensitive_values))
        return output

    monkeypatch.setattr(dcsync, "run_check", fake_run_check)
    monkeypatch.setattr(dcsync, "domain_sid", lambda *_args: DOMAIN_SID)
    searches = []

    def search(name, dc, domain, user, password, sids, attributes):
        searches.append((sids, attributes))
        return {sid: _account_entry() for sid in sids}

    monkeypatch.setattr(dcsync, "sid_entries", search)

    trustees = dcsync.dcsync_check(
        "192.0.2.1",
        "example.test",
        "poppy",
        "Password123!",
        {"MARA_DA"},
        ["DC01.example.test"],
    )

    assert [trustee["name"] for trustee in trustees] == [
        "MARA_DANIEL",
        "PARTIAL_USER",
    ]
    assert trustees[0]["complete"] is True
    assert trustees[1]["complete"] is False
    findings = dcsync.dcsync_findings(trustees, operator="tester")
    assert [finding.id for finding in findings] == ["PRIV-005"]
    assert "MARA_DANIEL" in findings[0].evidence_table.rows[0][0]
    assert commands[0][1][commands[0][1].index("-target-sid") + 1] == DOMAIN_SID
    assert commands[0][1][-1] == "example.test/poppy:Password123!"
    assert commands[0][2] == [
        "Password123!",
        "example.test/poppy:Password123!",
    ]
    assert searches == [(
        [f"{DOMAIN_SID}-2806"],
        ["sAMAccountType", "userAccountControl", "objectClass",
         "sAMAccountName", "servicePrincipalName"],
    )]


def test_dcsync_does_not_query_partial_rights_but_retains_unresolved_full_rights(monkeypatch):
    partial_sid = f"{DOMAIN_SID}-2001"
    full_sid = f"{DOMAIN_SID}-2002"
    acl = (
        _ace(0, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "partial", partial_sid)
        + _full_control_ace(1, "unknown", full_sid, "0xf01ff")
    )
    searches = []
    gaps = []
    monkeypatch.setattr(dcsync, "domain_sid", lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(dcsync, "run_check", lambda *_args, **_kwargs: acl)
    monkeypatch.setattr(
        dcsync, "sid_entries",
        lambda _name, _dc, _domain, _user, _password, sids, _attrs: searches.append(sids) or {},
    )
    monkeypatch.setattr(dcsync, "record_incomplete", lambda *args: gaps.append(args))

    trustees = dcsync.dcsync_check("dc", "example.test", "user", "password", set(), [])

    assert searches == [[full_sid]]
    assert len(gaps) == 1 and gaps[0][1] == full_sid
    assert "Account status unknown" in gaps[0][2]
    assert [(t["sid"], t["complete"]) for t in trustees] == [
        (partial_sid, False), (full_sid, True),
    ]
    assert f"`{full_sid}`" in dcsync.dcsync_findings(trustees, operator="tester")[0].commentary_note


def test_dcsync_excludes_disabled_accounts_and_keeps_groups_and_unknown(monkeypatch):
    names = ["enabled", "disabled", "computer", "group", "unknown", "broken"]
    sids = [f"{DOMAIN_SID}-{2000 + i}" for i in range(len(names))]
    acl = "".join(
        _full_control_ace(i, name, sid, "0xf01ff")
        for i, (name, sid) in enumerate(zip(names, sids))
    )
    outputs = {
        sids[0]: _account_entry(),
        sids[1]: _account_entry(uac=514),
        sids[2]: _account_entry(account_type=805306369, uac=4098),
        sids[3]: _account_entry(account_type=268435456, uac=None),
        sids[5]: _account_entry(uac=None),
    }
    incomplete = []

    def fake_run(name, command, sensitive_values):
        if name == "dcsync-rights":
            return acl
        pytest.fail(f"Unexpected command: {name}")

    monkeypatch.setattr(dcsync, "run_check", fake_run)
    monkeypatch.setattr(dcsync, "domain_sid", lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(dcsync, "sid_entries", lambda *_args: outputs)
    monkeypatch.setattr(dcsync, "record_incomplete", lambda *args: incomplete.append(args))
    trustees = dcsync.dcsync_check("dc", "example.test", "user", "password", set(), [])
    assert [(t["name"], t["account_status"]) for t in trustees] == [
        ("broken", "unknown"), ("enabled", "enabled"), ("group", "group"), ("unknown", "unknown")
    ]
    assert {entry[1] for entry in incomplete} == {sids[4], sids[5]}
    finding = dcsync.dcsync_findings(trustees, operator="tester")[0]
    rows = finding.evidence_table.rows
    assert f"`{sids[4]}`" in finding.commentary_note
    assert f"`{sids[5]}`" in finding.commentary_note
    assert f"`{sids[0]}`" not in finding.commentary_note
    assert all(not row[0].startswith(("disabled ", "computer ")) for row in rows)


def test_dcsync_batches_status_lookups_and_keeps_failed_batch_unknown(monkeypatch):
    sids = [f"{DOMAIN_SID}-{2000 + i}" for i in range(51)]
    acl = "".join(
        _full_control_ace(i, f"user-{i:02}", sid, "0xf01ff")
        for i, sid in enumerate(sids)
    )
    monkeypatch.setattr(dcsync, "domain_sid", lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(dcsync, "run_check", lambda *_args, **_kwargs: acl)
    incomplete = []
    monkeypatch.setattr(dcsync, "record_incomplete", lambda *args: incomplete.append(args))
    sizes = []

    def search(name, dc, domain, user, password, batch, attributes):
        sizes.append(len(batch))
        if len(batch) == 1:
            raise CheckExecutionError(name, [], stderr="LDAP unavailable")
        return {sid: _account_entry() for sid in batch}

    monkeypatch.setattr(dcsync, "sid_entries", search)
    trustees = dcsync.dcsync_check("dc", "example.test", "user", "password", set(), [])
    assert sizes == [50, 1]
    assert len(trustees) == 51 and trustees[-1]["account_status"] == "unknown"
    assert len(incomplete) == 1 and incomplete[0][1] == sids[-1]


@pytest.mark.parametrize("output", [
    {},
    _account_entry(uac=None),
    {"samaccounttype": [b"805306368", b"805306368"]},
    _account_entry(account_type=42),
    _account_entry(uac="invalid"),
])
def test_dcsync_account_status_rejects_incomplete_ldap_results(output):
    with pytest.raises(ValueError):
        dcsync._account_status(output)


def test_saved_expected_sids_are_validated():
    assert privileged._expected_dcsync_sids(
        {"expected_dcsync_sids": [f"{DOMAIN_SID.lower()}-1001"]}
    ) == {f"{DOMAIN_SID}-1001"}
    with pytest.raises(ADKitError, match="Invalid expected DCSync SID"):
        privileged._expected_dcsync_sids({"expected_dcsync_sids": ["MSOL_example"]})


@pytest.mark.parametrize("classes,spns,account,candidate", [
    ([b"msDS-GroupManagedServiceAccount"],
     [b"AADConnectProvisioningAgentCredentialStore/pGMSA_example"], b"pGMSA_example$", True),
    ([b"MSDS-GROUPMANAGEDSERVICEACCOUNT"],
     [b"aadconnectprovisioningagentcredentialstore/PGMSA_EXAMPLE"], b"pGMSA_example$", True),
    ([b"user"], [b"AADConnectProvisioningAgentCredentialStore/pGMSA_example"],
     b"pGMSA_example$", False),
    ([b"msDS-ManagedServiceAccount"], [b"AADConnectProvisioningAgentCredentialStore/pGMSA_example"],
     b"pGMSA_example$", False),
    ([b"msDS-GroupManagedServiceAccount"], [], b"pGMSA_example$", False),
    ([b"msDS-GroupManagedServiceAccount"],
     [b"AADConnectProvisioningAgentCredentialStore/other"], b"pGMSA_example$", False),
    ([b"msDS-GroupManagedServiceAccount"],
     [b"AADConnectProvisioningAgentCredentialStore/pGMSA_example/other"], b"pGMSA_example$", False),
    ([b"msDS-GroupManagedServiceAccount"],
     [b"AADConnectProvisioningAgentCredentialStore/pGMSA_example"], b"pGMSA_example", False),
])
def test_cloud_sync_candidate_requires_gmsa_and_matching_spn(monkeypatch, classes, spns, account, candidate):
    sid = f"{DOMAIN_SID}-2001"
    acl = (
        _ace(0, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "provAgentgMSA", sid)
        + _ace(1, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "provAgentgMSA", sid)
    )
    entry = {
        **_account_entry(), "objectclass": classes, "samaccountname": [account],
        "serviceprincipalname": spns, "description": [b"Azure AD cloud sync service account"],
    }
    monkeypatch.setattr(dcsync, "domain_sid", lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(dcsync, "run_check", lambda *_args, **_kwargs: acl)

    def search(*args):
        assert {"objectClass", "sAMAccountName", "servicePrincipalName"} <= set(args[-1])
        return {sid: entry}

    monkeypatch.setattr(dcsync, "sid_entries", search)
    trustees = dcsync.dcsync_check("dc", "example.test", "user", "password", set(), [])
    assert len(trustees) == 1
    assert trustees[0]["account_status"] == "enabled"
    assert trustees[0].get("cloud_sync_account") == (account.decode() if candidate else None)
    assert dcsync.dcsync_findings(trustees, operator="tester")


@pytest.mark.parametrize("approve", [False, True])
def test_cloud_sync_approval_persists_sid_and_keeps_saved_account_visible(monkeypatch, approve):
    sid = f"{DOMAIN_SID}-2001"
    session = {}
    trustee = {
        "name": "provAgentgMSA", "sid": sid, "rights": ["DS-Replication-Get-Changes"],
        "complete": True, "account_status": "enabled", "cloud_sync_account": "pGMSA_example$",
    }
    prompts, saves, observations = [], [], []

    def confirm(message, *, default):
        assert default is False
        assert "deployed Microsoft Entra Cloud Sync" in message
        assert sid in message and "pGMSA_example$" in message
        prompts.append(message)
        return approve

    monkeypatch.setattr(privileged.typer, "confirm", confirm)
    monkeypatch.setattr(privileged, "save_session", lambda data: saves.append(dict(data)))
    monkeypatch.setattr(privileged, "record_observation", observations.append)
    monkeypatch.setattr(privileged, "console", Console(file=io.StringIO()))
    expected = privileged._approve_cloud_sync_trustees(session, [trustee])
    assert expected == ({sid} if approve else set())
    assert len(prompts) == 1
    assert saves == ([{"expected_dcsync_sids": [sid]}] if approve else [])
    assert len(observations) == int(approve)
    if approve:
        assert sid in observations[0]
        assert privileged._approve_cloud_sync_trustees(session, [trustee]) == {sid}
        assert len(prompts) == len(saves) == 1
        assert len(observations) == 2


@pytest.mark.parametrize("changes", [
    {"rights": ["GenericAll"]},
    {"account_status": "unknown"},
    {"name": "UNKNOWN"},
    {"complete": False},
    {"cloud_sync_account": ""},
])
def test_unverified_or_broad_rights_are_not_offered_for_cloud_sync_approval(monkeypatch, changes):
    trustee = {
        "name": "provAgentgMSA", "sid": f"{DOMAIN_SID}-2001",
        "rights": ["DS-Replication-Get-Changes"], "complete": True,
        "account_status": "enabled", "cloud_sync_account": "pGMSA_example$",
        **changes,
    }
    monkeypatch.setattr(privileged.typer, "confirm", lambda *_args, **_kwargs: pytest.fail("Unexpected prompt"))
    monkeypatch.setattr(privileged, "save_session", lambda *_args: pytest.fail("Unexpected save"))
    assert privileged._approve_cloud_sync_trustees({}, [trustee]) == set()


def test_no_finding_when_all_trustees_are_excluded():
    assert dcsync.dcsync_findings([], operator="tester") == []


def test_generic_all_is_not_suppressed_by_expected_dcsync_exclusions(monkeypatch):
    output = io.StringIO()
    findings = []
    session = {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "expected_dcsync_sids": [f"{DOMAIN_SID}-2001", f"{DOMAIN_SID}-2002"],
    }
    trustees = [
        {"name": "expected", "sid": f"{DOMAIN_SID}-2001",
         "rights": ["GenericAll"], "complete": True},
        {"name": "MSOL_connector", "sid": f"{DOMAIN_SID}-2003",
         "rights": ["GenericAll"], "complete": True},
        {"name": "expected_replication", "sid": f"{DOMAIN_SID}-2002",
         "rights": ["DS-Replication-Get-Changes"], "complete": True},
        {"name": "MSOL_other", "sid": f"{DOMAIN_SID}-2004",
         "rights": ["DS-Replication-Get-Changes"], "complete": True},
    ]
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", findings.extend)
    monkeypatch.setattr(privileged, "require_session", lambda: session)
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
    monkeypatch.setattr(privileged, "builtin_accounts_check", lambda *_args: ({
        "administrator": {"enabled": False, "account_name": "administrator"},
        "guest": {"enabled": False, "account_name": "guest"},
    }, []))
    monkeypatch.setattr(privileged, "load_dc_hostnames", lambda: [])
    evidence = "".join([
        _full_control_ace(0, "expected", f"{DOMAIN_SID}-2001", "0xf01ff"),
        _ace(1, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "expected", f"{DOMAIN_SID}-2001"),
        _full_control_ace(2, "expected", f"{DOMAIN_SID}-2001", "0xf01ff",
                          ace_flags="INHERIT_ONLY_ACE"),
        _full_control_ace(3, "expected", f"{DOMAIN_SID}-2001", "0xf01ff",
                          ace_type="ACCESS_DENIED_ACE"),
        _full_control_ace(
            4, "expected", f"{DOMAIN_SID}-2001", "0xf01ff",
            ace_type="ACCESS_ALLOWED_OBJECT_ACE",
            object_type=(
                "[*]     Flags                     : ACE_OBJECT_TYPE_PRESENT\n"
                "[*]     Object type (GUID)        : Other (11111111-1111-1111-1111-111111111111)\n"
            ),
        ),
        _ace(5, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "expected", f"{DOMAIN_SID}-2001")
        .replace("ControlAccess (0x100)", "ReadProperty (0x10)"),
        _full_control_ace(6, "other", f"{DOMAIN_SID}-20010", "0xf01ff"),
        _full_control_ace(7, "MSOL_connector", f"{DOMAIN_SID}-2003", "0x10000000"),
    ])

    def collect(*_args):
        append_captured_evidence([CheckEvidence("dcsync-rights", [], evidence, "")])
        return trustees

    monkeypatch.setattr(privileged, "dcsync_check", collect)
    privileged.run_privileged_group_checks("pw")
    assert f"{DOMAIN_SID}-2001" in output.getvalue()
    assert f"{DOMAIN_SID}-2003" in output.getvalue()
    assert f"{DOMAIN_SID}-2002" not in output.getvalue()
    assert f"{DOMAIN_SID}-2004" not in output.getvalue()
    finding = next(finding for finding in findings if finding.id == "PRIV-005")
    assert len(finding.evidence_table.rows) == 2
    assert all("(GenericAll)" in row[0] for row in finding.evidence_table.rows)
    assert len(finding.screenshot_steps) == 1
    assert finding.screenshot_steps[0].table is None
    assert finding.screenshot_steps[0].wrap
    assert finding.screenshot_steps[0].wide
    assert "`dacledit.py`" in finding.commentary
    assert "DCSync is an attack technique" in finding.commentary
    assert "authenticated as `user` (standard user)" in finding.commentary
    assert "not an effective-permissions calculation" in finding.commentary_note
    assert "Domain-wide `GenericAll`" in finding.commentary
    assert not finding.technical_details
    sections = format_finding_sections(finding)
    assert sections["Commentary"].index("expected (") < sections["Commentary"].index("**Note**:")
    screenshot = next(
        step.output for step in finding.screenshot_steps if "ACE[0] info" in step.output
    )
    assert all(f"ACE[{index}] info" in screenshot for index in (0, 1, 7))
    assert all(f"ACE[{index}] info" not in screenshot for index in (2, 3, 4, 5, 6))


@pytest.mark.parametrize("count", [1, 2])
def test_dcsync_finding_only_reports_complete_rights(count):
    complete = [
        {"name": f"user-{i}", "sid": f"{DOMAIN_SID}-{i}", "rights": ["right"], "complete": True}
        for i in range(count)
    ]
    partial = {"name": "partial", "sid": f"{DOMAIN_SID}-999", "rights": [], "complete": False}
    assert dcsync.dcsync_findings([partial], operator="tester") == []
    finding = dcsync.dcsync_findings([*complete, partial], operator="tester")[0]
    assert "core DCSync right set" in finding.commentary
    assert "Filtered Set is an additional right" not in finding.commentary
    assert "Some reported principals" not in finding.commentary
    rows = finding.evidence_table.rows
    assert len(rows) == count
    assert all("partial" not in row[0] for row in rows)
    evidence = format_finding_sections(finding)["Commentary"]
    noun = "principal was" if count == 1 else "principals were"
    assert f"The following {noun} found to have the complete core DCSync right set" in evidence
    assert "authenticated as `tester` (standard user)" in evidence
    assert "{operator}" not in evidence
    assert rows[0] == (f"user-0 ({DOMAIN_SID}-0)",)
    assert "user-0" in evidence and f"{DOMAIN_SID}-0" in evidence
    if count == 2:
        assert rows[1] == (f"user-1 ({DOMAIN_SID}-1)",)
        assert "user-1" in evidence
    assert f"The following {noun} found" in render_html([finding])


@pytest.mark.parametrize("unknown_count", [0, 1, 2])
@pytest.mark.parametrize("cisco_complete", [False, True])
@pytest.mark.parametrize("include_resolved", [False, True])
def test_dcsync_output_and_findings(monkeypatch, unknown_count, cisco_complete, include_resolved):
    output = io.StringIO()
    findings = []
    session = {
        "dc_ip": "dc", "domain": "example.test", "standard_user": "user",
        "expected_dcsync_sids": [
            f"{DOMAIN_SID}-1001", f"{DOMAIN_SID}-1002", f"{DOMAIN_SID}-1006",
            f"{DOMAIN_SID}-1010",
        ],
    }
    trustees = [
        {
            "name": "expected", "sid": f"{DOMAIN_SID}-1001",
            "rights": ["right"], "complete": True,
        },
        {"name": "partial", "sid": f"{DOMAIN_SID}-1003", "rights": ["right"], "complete": False},
        {"name": "EXAMPLE\\mSoL_connector", "sid": f"{DOMAIN_SID}-1004",
         "rights": ["right"], "complete": True},
        {"name": "Cisco_Connector", "sid": f"{DOMAIN_SID}-1006",
         "rights": ["right"], "complete": cisco_complete},
        {"name": "UNKNOWN", "sid": f"{DOMAIN_SID}-1007", "rights": ["right"], "complete": False},
        {"name": "provAgentgMSA", "sid": f"{DOMAIN_SID}-1020", "rights": ["right"],
         "complete": True, "account_status": "enabled", "cloud_sync_account": "pGMSA_example$"},
    ]
    if include_resolved:
        trustees.extend([
            {"name": "unexpected", "sid": f"{DOMAIN_SID}-1002",
             "rights": ["right"], "complete": True, "account_status": "unknown"},
            {"name": "msolother", "sid": f"{DOMAIN_SID}-1005",
             "rights": ["right"], "complete": True},
        ])
    trustees.extend(
        {"name": "UNKNOWN", "sid": f"{DOMAIN_SID}-{1010 + i}",
         "rights": ["right"], "complete": True, "account_status": "unknown"}
        for i in range(unknown_count)
    )
    monkeypatch.setattr(privileged, "console", Console(file=output, width=160))
    monkeypatch.setattr(privileged, "print_section", lambda *_args: None)
    monkeypatch.setattr(privileged, "print_info", lambda message: print(message, file=output))
    monkeypatch.setattr(privileged, "progress", lambda *_args: nullcontext())
    monkeypatch.setattr(privileged, "record_findings", findings.extend)
    monkeypatch.setattr(privileged, "require_session", lambda: session)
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
    monkeypatch.setattr(privileged, "builtin_accounts_check", lambda *_args: ({
        "administrator": {"enabled": False, "account_name": "administrator"},
        "guest": {"enabled": False, "account_name": "guest"},
    }, []))
    monkeypatch.setattr(privileged, "load_dc_hostnames", lambda: [])
    monkeypatch.setattr(privileged.typer, "confirm", lambda *_args, **_kwargs: True)
    saves = []
    monkeypatch.setattr(privileged, "save_session", lambda data: saves.append(dict(data)))
    monkeypatch.setattr(privileged, "record_observation", lambda *_args: None)
    def check_dcsync(*_args):
        append_captured_evidence([CheckEvidence(
            "dcsync-rights", ["dacledit.py", "example/user:pw"],
            _full_control_ace(0, "unexpected", f"{DOMAIN_SID}-1002", "0xf01ff")
            + _full_control_ace(1, "expected", f"{DOMAIN_SID}-1001", "0xf01ff"),
            "",
        )])
        return trustees

    monkeypatch.setattr(privileged, "dcsync_check", check_dcsync)
    privileged.run_privileged_group_checks("pw")
    text = output.getvalue()
    assert len(saves) == 1 and f"{DOMAIN_SID}-1020" in saves[0]["expected_dcsync_sids"]
    assert "Approved Cloud Sync replication account" in text
    assert f"{DOMAIN_SID}-1001" not in text
    assert (f"{DOMAIN_SID}-1002" in text) is include_resolved
    assert "partial" not in text
    assert "mSoL_connector" not in text
    assert ("msolother" in text) is include_resolved
    assert ("Cisco_Connector" in text) is cisco_complete
    assert "Select confirmed expected" not in text
    assert ("UNKNOWN" in text) is (unknown_count > 0)
    assert f"{DOMAIN_SID}-1007" not in text
    for i in range(unknown_count):
        assert f"{DOMAIN_SID}-{1010 + i}" in text
    total = 2 * int(include_resolved) + unknown_count + int(cisco_complete)
    assert ("No unexpected trustees found" in text) is (total == 0)
    assert "unresolved trustee" not in text
    if total:
        finding = next(finding for finding in findings if finding.id == "PRIV-005")
        rows = finding.evidence_table.rows
        assert len(rows) == total
        assert all("provAgentgMSA" not in row[0] for row in rows)
        assert sum(row[0].startswith("UNKNOWN (") for row in rows) == unknown_count
        for i in range(unknown_count):
            assert f"`{DOMAIN_SID}-{1010 + i}`" in finding.commentary_note
        assert any(row[0].startswith("Cisco_Connector (") for row in rows) is cisco_complete
        assert all("mSoL_connector" not in row[0] and "partial" not in row[0] for row in rows)
        if include_resolved:
            commentary = format_finding_sections(finding)["Commentary"]
            assert "$ dacledit.py" in commentary and "[REDACTED]" in commentary
            assert "Trustee (SID)             : unexpected" in commentary
            assert "Trustee (SID)             : expected" not in commentary
            assert commentary.index("ACE[0]") < commentary.index("**Note**:")
            assert 'class="commentary-excerpt"' in render_html([finding])
    else:
        assert not findings
