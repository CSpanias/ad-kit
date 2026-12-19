

from ad_kit.checks import nopac
from ad_kit.reporting.markdown import format_finding_sections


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
    assert findings[0].title == "NoPAC Vulnerability Indicators Identified"
    assert findings[0].affected_assets == ["192.0.2.1"]
    assert findings[0].evidence[0] == (
        "192.0.2.1 returned a TGT of 1800 bytes with a PAC and 1700 bytes without a PAC."
    )
    assert "The operator authenticated as `poppy` (standard user)" in findings[0].commentary
    assert findings[0].evidence_in_commentary
    assert findings[0].commentary_note_after_evidence
    assert "not proof that the full attack chain is exploitable" in (
        " ".join(findings[0].commentary_note.split())
    )
    sections = format_finding_sections(findings[0])
    assert "Evidence" not in sections
    assert sections["Commentary"].index("192.0.2.1 returned a TGT") < (
        sections["Commentary"].index("**Note**:")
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
    assert "Result: Indicator observed" in (tmp_path / "nopac-192.0.2.1.txt").read_text(
        encoding="utf-8"
    )
    assert "Result: Indicator not observed" in (tmp_path / "nopac-192.0.2.2.txt").read_text(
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
