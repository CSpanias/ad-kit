import pytest

from ad_kit.checks import password_never_expires, password_not_required


@pytest.mark.parametrize(("module", "check", "flag", "finding"), [
    (password_not_required, "password_not_required_check", 32, "PASS-002"),
    (password_never_expires, "password_never_expires_check", 65536, "PASS-003"),
])
def test_password_checks_return_existing_result_shape(monkeypatch, module, check, flag, finding):
    calls = []

    def query(*args):
        calls.append(args)
        return ["alice", "bob"]

    monkeypatch.setattr(module, "query_password_flag_accounts", query)
    result, findings = getattr(module, check)("dc", "user", "password", "example.test")
    assert calls == [(check.replace("_check", "").replace("_", "-"),
                      "dc", "example.test", "user", "password", flag)]
    assert result == {"accounts": ["alice", "bob"], "account_count": 2}
    assert [item.id for item in findings] == [finding]


@pytest.mark.parametrize(("module", "check"), [
    (password_not_required, "password_not_required_check"),
    (password_never_expires, "password_never_expires_check"),
])
def test_empty_password_check_has_no_finding(monkeypatch, module, check):
    monkeypatch.setattr(module, "query_password_flag_accounts", lambda *_args: [])
    result, findings = getattr(module, check)("dc", "user", "password", "example.test")
    assert result == {"accounts": [], "account_count": 0}
    assert not findings
