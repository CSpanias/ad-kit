import pytest
from impacket.ldap.ldapasn1 import SearchResultEntry

from ad_kit.checks import privileged_excessive
from ad_kit.core.checks import capture_check_evidence
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.privileged import PRIVILEGED_GROUPS, PrivilegedMember
from ad_kit.reporting.html import render_html
from ad_kit.reporting.markdown import format_findings


def _entry(name):
    entry = SearchResultEntry()
    entry["objectName"] = f"CN={name},DC=example"
    values = {"sAMAccountName": [name.encode()]}
    for index, (key, items) in enumerate(values.items()):
        attribute = entry["attributes"].getComponentType().clone()
        attribute["type"] = key
        for value_index, value in enumerate(items):
            attribute["vals"].setComponentByPosition(value_index, value)
        entry["attributes"].setComponentByPosition(index, attribute)
    return entry


def test_enabled_user_population_queries_only_names_and_applies_exclusions(monkeypatch):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {
        "domain": "example.test", "excluded_users": ["TEST USER"],
    })
    monkeypatch.setattr(
        privileged_excessive,
        "get_privileged_group_members_with_types",
        lambda *_args: ({group: [] for group in PRIVILEGED_GROUPS},
                        {group: [] for group in PRIVILEGED_GROUPS}),
    )
    output = [_entry(f"account-{index}") for index in range(100)] + [_entry("Test User")]
    calls = []

    def fake_search(name, dc, domain, user, password, query, attributes):
        calls.append(name)
        assert (dc, domain, user, password) == ("dc", "example.test", "user", "password")
        assert query == privileged_excessive.ENABLED_USER_FILTER
        assert attributes == ["sAMAccountName"]
        return output, dc

    monkeypatch.setattr(privileged_excessive, "authenticated_ldap_search", fake_search)
    results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "password")

    assert calls == ["privileged-enabled-users"]
    assert results["enabled_users"] == 100
    assert set(results) == {"enabled_users", "groups"}
    assert not findings


@pytest.mark.parametrize(("count", "noun"), [(1, "account"), (2, "accounts")])
def test_group_review_report_uses_correct_account_form(monkeypatch, count, noun):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members_with_types",
        lambda *_args: (
            {group: ["user-0"] if group == "Domain Admins" else []
             for group in PRIVILEGED_GROUPS},
            {group: [PrivilegedMember("user-0", "user", None)]
             if group == "Domain Admins" else [] for group in PRIVILEGED_GROUPS},
        ),
    )
    monkeypatch.setattr(
        privileged_excessive, "authenticated_ldap_search",
        lambda *_args, **_kwargs: ([_entry(f"user-{i}") for i in range(count)], "dc"),
    )
    _, findings = privileged_excessive.privileged_excessive_check("dc", "user", "password")
    finding, = findings
    count_word = {1: "one", 2: "two"}[count]
    sentence = f"The domain contained {count_word} enabled user {noun}"
    assert sentence in finding.evidence_table.introduction
    assert finding.evidence_table.rows[0][1] == "1"
    assert sentence in format_findings([finding])
    assert sentence in render_html([finding])


def test_enabled_user_parser_preserves_names():
    output = [_entry("Service Account"), _entry("Other")]
    assert privileged_excessive._enabled_user_accounts(output, set()) == {
        "Service Account", "Other",
    }


@pytest.mark.parametrize("entries", [
    [],
    [_entry("")],
    [_entry("alice"), _entry("ALICE")],
])
def test_enabled_user_parser_rejects_incomplete_output(entries):
    with pytest.raises(CheckExecutionError):
        privileged_excessive._enabled_user_accounts(entries, set())


def test_enabled_user_parser_rejects_all_users_excluded():
    with pytest.raises(CheckExecutionError, match="No enabled users"):
        privileged_excessive._enabled_user_accounts([_entry("alice")], {"alice"})


@pytest.mark.parametrize(("enabled_count", "expected"), [(9, False), (10, True)])
@pytest.mark.parametrize("group", ["Domain Admins", "Administrators"])
def test_admin_review_uses_enabled_user_count_not_other_objects(
    monkeypatch, enabled_count, expected, group
):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {
        "domain": "example.test", "excluded_users": ["tester"],
    })
    entries = [_entry(f"user-{index}") for index in range(200)] + [_entry("tester")]
    monkeypatch.setattr(
        privileged_excessive, "authenticated_ldap_search", lambda *_args: (entries, "dc")
    )
    typed = {name: [] for name in PRIVILEGED_GROUPS}
    typed[group] = [
        PrivilegedMember(f"USER-{index}", "user", None) for index in range(enabled_count)
    ] + [
        PrivilegedMember("user-50", "group", None),
        PrivilegedMember("server$", "computer", None),
        PrivilegedMember("disabled", "user", None),
        PrivilegedMember("foreign", "other", None),
    ]
    members = {name: [member.name for member in values] for name, values in typed.items()}
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members_with_types",
        lambda *_args: (members, typed),
    )
    with capture_check_evidence() as evidence:
        results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "pw")
    result = results["groups"][group]
    assert (result["member_count"], result["group_count"], result["computer_count"],
            result["other_count"], result["review"]) == (enabled_count, 1, 1, 2, expected)
    assert result["percentage"] == enabled_count / 2
    assert [finding.id for finding in findings] == (["PRIV-001"] if expected else [])
    if expected:
        assert findings[0].evidence_table.rows == [
            (group, "10", "5.0%", "1", "1", "2", "10 or more enabled users")
        ]
        assert "rather than establishing" in findings[0].commentary_note.replace("\n", " ")
        assert "AD-Kit" not in findings[0].commentary + findings[0].evidence_table.introduction
        assert "exclusion" not in findings[0].evidence_table.introduction
        assert any("enabled users: 10; groups: 1; computers: 1; other: 2" in record.stdout
                   for record in evidence if record.name == "privileged-group-review")


def test_temporary_groups_exempt_renamed_builtin_but_flag_other_members(monkeypatch):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {
        "domain": "example.test",
    })
    monkeypatch.setattr(
        privileged_excessive, "authenticated_ldap_search",
        lambda *_args: ([_entry("renamed"), _entry("regular")], "dc"),
    )
    typed = {name: [] for name in PRIVILEGED_GROUPS}
    builtin = PrivilegedMember("renamed", "user", "S-1-5-21-1-2-3-500")
    typed["Enterprise Admins"] = [builtin]
    typed["Schema Admins"] = [builtin]
    members = {name: [member.name for member in values] for name, values in typed.items()}
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members_with_types",
        lambda *_args: (members, typed),
    )
    results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "pw")
    assert not results["groups"]["Enterprise Admins"]["review"]
    assert not results["groups"]["Schema Admins"]["review"]
    assert not findings

    typed["Enterprise Admins"].append(PrivilegedMember("regular", "user", None))
    typed["Schema Admins"].append(PrivilegedMember("delegated", "group", None))
    members = {name: [member.name for member in values] for name, values in typed.items()}
    results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "pw")
    assert results["groups"]["Enterprise Admins"]["review"]
    assert results["groups"]["Schema Admins"]["review"]
    assert [row[-1] for row in findings[0].evidence_table.rows] == [
        "Membership requires validation", "Membership requires validation",
    ]


def test_existing_percentage_trigger_uses_enabled_users(monkeypatch):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(
        privileged_excessive, "authenticated_ldap_search",
        lambda *_args: ([_entry(f"user-{i}") for i in range(100)], "dc"),
    )
    typed = {name: [] for name in PRIVILEGED_GROUPS}
    typed["DNSAdmins"] = [PrivilegedMember(f"user-{i}", "user", None) for i in range(10)]
    members = {name: [member.name for member in values] for name, values in typed.items()}
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members_with_types",
        lambda *_args: (members, typed),
    )
    results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "pw")
    assert results["groups"]["DNSAdmins"]["percentage"] == 10.0
    assert findings[0].evidence_table.rows[0][-1] == "10% or more enabled users"


def test_fourteen_domain_admins_in_320_user_domain_require_review(monkeypatch):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(
        privileged_excessive, "authenticated_ldap_search",
        lambda *_args: ([_entry(f"user-{i}") for i in range(320)], "dc"),
    )
    typed = {name: [] for name in PRIVILEGED_GROUPS}
    typed["Domain Admins"] = [PrivilegedMember(f"user-{i}", "user", None) for i in range(14)]
    typed["Administrators"] = typed["Domain Admins"] + [
        PrivilegedMember("Domain Admins", "group", None),
        PrivilegedMember("Enterprise Admins", "group", None),
    ]
    members = {name: [member.name for member in values] for name, values in typed.items()}
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members_with_types",
        lambda *_args: (members, typed),
    )
    results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "pw")
    assert results["groups"]["Domain Admins"]["percentage"] == 4.4
    assert results["groups"]["Administrators"]["member_count"] == 14
    assert results["groups"]["Administrators"]["group_count"] == 2
    assert {row[0] for row in findings[0].evidence_table.rows} == {
        "Domain Admins", "Administrators",
    }
    report = render_html(findings)
    assert "Privileged Active Directory Group Membership Requires Review" in report
    assert "10 or more enabled users" in report
    assert "| Domain Admins | 14 | 4.4% |" in format_findings(findings)
