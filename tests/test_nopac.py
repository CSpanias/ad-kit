from contextlib import nullcontext

from ad_kit.checks import nopac
from ad_kit.commands.checks import hosts
from ad_kit.core.checks import CheckEvidence, append_captured_evidence
from ad_kit.core.finding import Finding


def _tgt(length):
    return (b"\x00" * length, None, b"old-key", b"session-key")


def test_username_strips_domain_and_upn():
    assert nopac._username("poppy") == "poppy"
    assert nopac._username("EXAMPLE\\poppy") == "poppy"
    assert nopac._username("poppy@example.test") == "poppy"


def test_nopac_check_compares_ticket_sizes_and_finds_vulnerable_dc(monkeypatch, tmp_path):
    monkeypatch.setattr(nopac, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(nopac, "append_captured_evidence", lambda *_args: None)
    monkeypatch.setattr(nopac, "record_incomplete", lambda *_args, **_kwargs: None)
    requests = []

    def get_tgt(
        client_name, password, domain, lmhash, nthash, kdcHost=None, requestPAC=True, **_kwargs
    ):
        requests.append((kdcHost, requestPAC, domain))
        if kdcHost == "192.0.2.3":
            raise OSError("KDC unavailable")
        size = 1800 if requestPAC else (1700 if kdcHost == "192.0.2.1" else 1800)
        return _tgt(size)

    monkeypatch.setattr(nopac, "getKerberosTGT", get_tgt)

    results, findings = nopac.nopac_check(
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        "poppy",
        "Password123!",
        "example.test",
    )

    assert [result["status"] for result in results] == [
        "Vulnerable",
        "Not vulnerable",
        "Unable to assess",
    ]
    assert [finding.id for finding in findings] == ["NOPAC-001"]
    assert findings[0].affected_assets == ["192.0.2.1"]
    assert findings[0].evidence[0] == (
        "192.0.2.1 returned a TGT of 1800 bytes with a PAC and 1700 bytes without a PAC."
    )
    assert requests == [
        ("192.0.2.1", True, "example.test"),
        ("192.0.2.1", False, "example.test"),
        ("192.0.2.2", True, "example.test"),
        ("192.0.2.2", False, "example.test"),
        ("192.0.2.3", True, "example.test"),
        ("192.0.2.3", False, "example.test"),
    ]
    assert "Password123!" not in (tmp_path / "nopac-192.0.2.1.txt").read_text(
        encoding="utf-8"
    )


def test_nopac_stops_all_requests_after_auth_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(nopac, "get_evidence_dir", lambda: tmp_path)
    monkeypatch.setattr(nopac, "append_captured_evidence", lambda *_args: None)
    monkeypatch.setattr(nopac, "record_incomplete", lambda *_args, **_kwargs: None)
    calls = []

    def get_tgt(
        client_name, password, domain, lmhash, nthash, kdcHost=None, requestPAC=True, **_kwargs
    ):
        calls.append((kdcHost, requestPAC))
        raise nopac.KerberosError(
            error=nopac.constants.ErrorCodes.KDC_ERR_PREAUTH_FAILED.value
        )

    monkeypatch.setattr(nopac, "getKerberosTGT", get_tgt)
    results, findings = nopac.nopac_check(
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"], "poppy", "Password123!", "example.test"
    )

    assert [result["status"] for result in results] == ["Unable to assess"] * 3
    assert findings == []
    assert calls == [("192.0.2.1", True)]
    skipped = (tmp_path / "nopac-192.0.2.2.txt").read_text(encoding="utf-8")
    assert "Skipped" in skipped
    assert "no request was sent" in skipped
    assert "request failed" not in skipped


def test_nopac_screenshot_preserves_ticket_sizes_and_result(monkeypatch):
    finding = Finding("NOPAC-001", "Title", "Commentary", "Fix")
    finding.affected_assets.append("192.0.2.1")
    monkeypatch.setattr(hosts, "require_session", lambda: {
        "dc_ip": "192.0.2.1", "standard_user": "user", "domain": "example.test",
    })
    monkeypatch.setattr(hosts, "progress", lambda *_args: nullcontext())
    recorded = []
    monkeypatch.setattr(hosts, "record_findings", recorded.extend)

    def check(*_args):
        append_captured_evidence([CheckEvidence(
            "nopac-192.0.2.1", [], "Result: Vulnerable", "",
        )])
        return ([{
            "dc_ip": "192.0.2.1", "with_pac_size": 1800,
            "without_pac_size": 1700, "status": "Vulnerable",
        }], [finding])

    monkeypatch.setattr(hosts, "nopac_check", check)
    hosts.run_nopac_checks("secret")
    step = recorded[0].screenshot_steps[0]
    assert step.table is not None
    assert step.table.rows == [("PAC requested", "1800 bytes"), ("PAC not requested", "1700 bytes")]
    assert "Assessment: Vulnerable" in step.output
    assert "`getKerberosTGT`" in recorded[0].technical_details
