import pytest
from impacket.ldap.ldapasn1 import SearchResultEntry

from ad_kit.checks import privileged_excessive
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.privileged import PRIVILEGED_GROUPS
from ad_kit.reporting.html import render_html
from ad_kit.reporting.markdown import format_findings


def _entry(name, admin_count=None):
    entry = SearchResultEntry()
    entry["objectName"] = f"CN={name},DC=example"
    values = {"sAMAccountName": [name.encode()]}
    if admin_count is not None:
        values["adminCount"] = [str(admin_count).encode()]
    for index, (key, items) in enumerate(values.items()):
        attribute = entry["attributes"].getComponentType().clone()
        attribute["type"] = key
        for value_index, value in enumerate(items):
            attribute["vals"].setComponentByPosition(value_index, value)
        entry["attributes"].setComponentByPosition(index, attribute)
    return entry


@pytest.mark.parametrize(("protected", "finding_expected"), [(25, True), (24, False)])
def test_admin_count_uses_enabled_user_population(monkeypatch, protected, finding_expected):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {
        "domain": "example.test", "excluded_users": ["TEST USER"],
    })
    monkeypatch.setattr(
        privileged_excessive,
        "get_privileged_group_members",
        lambda *_args: {group: [] for group in PRIVILEGED_GROUPS},
    )
    output = [
        _entry(f"account-{index}", 1 if index < protected else None)
        for index in range(100)
    ] + [_entry("Test User", 1)]
    calls = []

    def fake_search(name, dc, domain, user, password, query, attributes):
        calls.append(name)
        assert (dc, domain, user, password) == ("dc", "example.test", "user", "password")
        assert query == privileged_excessive.ENABLED_USER_FILTER
        assert attributes == ["sAMAccountName", "adminCount"]
        return output, dc

    monkeypatch.setattr(privileged_excessive, "authenticated_ldap_search", fake_search)
    results, findings = privileged_excessive.privileged_excessive_check("dc", "user", "password")

    assert calls == ["privileged-enabled-users"]
    assert results["enabled_users"] == 100
    assert results["admin_count"] == {
        "member_count": protected,
        "percentage": float(protected),
        "members": sorted(f"account-{index}" for index in range(protected)),
    }
    assert [finding.id for finding in findings] == (["PRIV-002"] if finding_expected else [])
    if finding_expected:
        table = findings[0].evidence_table
        assert findings[0].evidence_in_commentary
        assert "100 enabled user accounts" in table.introduction
        assert table.columns == ("Indicator", "Accounts", "% Enabled Users")
        assert table.rows == [("adminCount=1", "25", "25.0%")]


@pytest.mark.parametrize(("count", "noun"), [(1, "account"), (2, "accounts")])
def test_admin_count_report_uses_correct_account_form(monkeypatch, count, noun):
    monkeypatch.setattr(privileged_excessive, "require_session", lambda: {"domain": "example.test"})
    monkeypatch.setattr(
        privileged_excessive, "get_privileged_group_members",
        lambda *_args: {group: [] for group in PRIVILEGED_GROUPS},
    )
    monkeypatch.setattr(
        privileged_excessive, "authenticated_ldap_search",
        lambda *_args, **_kwargs: ([_entry(f"user-{i}", 1) for i in range(count)], "dc"),
    )
    _, findings = privileged_excessive.privileged_excessive_check("dc", "user", "password")
    finding = next(finding for finding in findings if finding.id == "PRIV-002")
    count_word = {1: "one", 2: "two"}[count]
    sentence = f"The domain contained {count_word} enabled user {noun}"
    assert sentence in finding.evidence_table.introduction
    assert finding.evidence_table.rows[0][1] == str(count)
    assert sentence in format_findings([finding])
    assert sentence in render_html([finding])


def test_enabled_user_parser_preserves_names_and_zero_admin_count():
    output = [_entry("Service Account", 1), _entry("Other", 0)]
    assert privileged_excessive._enabled_user_accounts(output, set()) == {
        "Service Account": True, "Other": False,
    }


@pytest.mark.parametrize("entries", [
    [],
    [_entry("", 1)],
    [_entry("alice", "invalid")],
    [_entry("alice"), _entry("ALICE")],
    [_entry("alice", "")],
])
def test_enabled_user_parser_rejects_incomplete_output(entries):
    with pytest.raises(CheckExecutionError):
        privileged_excessive._enabled_user_accounts(entries, set())


def test_enabled_user_parser_rejects_all_users_excluded():
    with pytest.raises(CheckExecutionError, match="No enabled users"):
        privileged_excessive._enabled_user_accounts([_entry("alice")], {"alice"})
