import pytest

from ad_kit.checks import builtin_accounts
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.reporting.markdown import format_finding_sections

DOMAIN_SID = "S-1-5-21-1-2-3"


def _account(name, uac):
    return {
        "samaccountname": [name.encode()],
        "useraccountcontrol": [str(uac).encode()],
    }


@pytest.mark.parametrize("admin_name", ["Admin", "Renamed Admin"])
def test_builtin_accounts_resolve_renamed_accounts_by_sid(monkeypatch, admin_name):
    calls = []
    monkeypatch.setattr(builtin_accounts, "domain_sid", lambda *_args: DOMAIN_SID)

    def search(name, dc, domain, user, password, sids, attributes):
        calls.append((name, sids, attributes))
        return {
            f"{DOMAIN_SID}-500": _account(admin_name, 512),
            f"{DOMAIN_SID}-501": _account("Guest", 514),
        }

    monkeypatch.setattr(builtin_accounts, "sid_entries", search)
    accounts, findings = builtin_accounts.builtin_accounts_check(
        "192.0.2.1", "example.test", "user", "password"
    )
    assert accounts["administrator"]["account_name"] == admin_name
    assert accounts["administrator"]["enabled"] is True
    assert accounts["administrator"]["user_account_control"] == 512
    assert accounts["guest"]["enabled"] is False
    assert [finding.id for finding in findings] == ["PRIV-004"]
    assert f"for the account `{admin_name}`, confirming that it was enabled" in (
        findings[0].commentary
    )
    assert "`ACCOUNTDISABLE` flag was not set for" in findings[0].commentary
    status_sentence = findings[0].commentary.split(
        "`ACCOUNTDISABLE` flag was not set for", 1
    )[1].split(".", 1)[0]
    assert f"`{admin_name}`" in status_sentence
    assert "RID" not in status_sentence
    assert "even when" not in findings[0].commentary
    assert findings[0].commentary.index("Compromise of the built-in") < (
        findings[0].commentary.index("The operator")
    )
    table = findings[0].evidence_table
    assert findings[0].evidence_in_commentary
    assert "with RID 500" in table.introduction
    assert table.columns == ("Account", "sAMAccountName")
    assert table.rows == [("Administrator", admin_name)]
    assert "| Account |" not in format_finding_sections(findings[0])["Commentary"]
    assert "Consider disabling" in findings[0].remediation
    assert "renaming" not in findings[0].remediation
    assert calls == [(
        "builtin-account-status", [f"{DOMAIN_SID}-500", f"{DOMAIN_SID}-501"],
        ["sAMAccountName", "userAccountControl"],
    )]


@pytest.mark.parametrize("account_name", ["Administrator", "administrator"])
def test_builtin_administrator_default_name_retains_rename_guidance(monkeypatch, account_name):
    monkeypatch.setattr(builtin_accounts, "domain_sid", lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(builtin_accounts, "sid_entries", lambda *_args: {
        f"{DOMAIN_SID}-500": _account(account_name, 512),
        f"{DOMAIN_SID}-501": _account("Guest", 514),
    })
    _, findings = builtin_accounts.builtin_accounts_check("dc", "example.test", "user", "password")
    assert "name other than the default `Administrator`" not in findings[0].commentary
    assert "Consider renaming or disabling" in findings[0].remediation
    assert "relative identifier (RID) 500" in findings[0].evidence_table.introduction


@pytest.mark.parametrize("failure", ["missing", "empty_name", "missing_status", "invalid_status"])
def test_failed_builtin_account_does_not_hide_other_account(monkeypatch, failure):
    incomplete = []
    monkeypatch.setattr(
        builtin_accounts, "record_incomplete", lambda *args: incomplete.append(args)
    )
    monkeypatch.setattr(builtin_accounts, "domain_sid", lambda *_args: DOMAIN_SID)
    admin = _account("Administrator", 512)
    if failure == "empty_name":
        admin["samaccountname"] = [b""]
    elif failure == "missing_status":
        del admin["useraccountcontrol"]
    elif failure == "invalid_status":
        admin["useraccountcontrol"] = [b"invalid"]
    entries = {f"{DOMAIN_SID}-501": _account("Guest", 512)}
    if failure != "missing":
        entries[f"{DOMAIN_SID}-500"] = admin
    monkeypatch.setattr(builtin_accounts, "sid_entries", lambda *_args: entries)
    accounts, findings = builtin_accounts.builtin_accounts_check(
        "dc", "example.test", "user", "password"
    )
    assert accounts["administrator"]["enabled"] is None
    assert accounts["administrator"]["user_account_control"] is None
    assert accounts["guest"]["enabled"] is True
    assert [finding.id for finding in findings] == ["PRIV-003"]
    assert len(incomplete) == 1 and f"{DOMAIN_SID}-500" in incomplete[0]


@pytest.mark.parametrize("failure", ["domain", "batch"])
def test_failed_ldap_search_marks_accounts_unknown(monkeypatch, failure):
    incomplete = []
    monkeypatch.setattr(
        builtin_accounts, "record_incomplete", lambda *args: incomplete.append(args)
    )

    def fail(*_args):
        raise CheckExecutionError("lookup", [], stderr="LDAP unavailable")

    monkeypatch.setattr(builtin_accounts, "domain_sid", fail if failure == "domain"
                        else lambda *_args: DOMAIN_SID)
    monkeypatch.setattr(builtin_accounts, "sid_entries", fail)
    accounts, findings = builtin_accounts.builtin_accounts_check(
        "dc", "example.test", "user", "password"
    )
    assert all(account["enabled"] is None for account in accounts.values())
    assert not findings and len(incomplete) == (1 if failure == "domain" else 2)
