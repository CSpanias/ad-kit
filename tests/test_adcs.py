from ad_kit.checks import adcs
from ad_kit.core.findings import load_finding


def test_adcs_check_only_counts_vulnerabilities_and_deduplicates(monkeypatch):
    output = """Certificate Authorities
  0
    CA Name : MOLLYSEC-ROOT-CA
    [!] Vulnerabilities
      ESC8 : Web enrollment is enabled.
    [*] Remarks
      ESC8 : this is only a remark.
Certificate Templates
  0
    Template Name : ESC1
    [*] Remarks
      ESC1 : the template name alone is not a vulnerability.
  1
    Template Name : VulnerableTemplate
    [!] Vulnerabilities
      ESC1 : Enrollee supplies subject and template allows client authentication.
      ESC1 : repeated ESC1 detail.
      ESC15 : Version 1 template accepts application policies.
      ESC17 : Enrollee supplies subject and template allows server authentication.
    [*] Remarks
      ESC1 : a remark is not a vulnerability.
"""
    loaded_findings = []

    monkeypatch.setattr(adcs, "run_check", lambda *_args: output)

    def fake_load_finding(category, finding_id):
        assert category == "adcs"
        loaded_findings.append(finding_id)
        return adcs.Finding(
            id=finding_id,
            title=finding_id,
            commentary="",
            remediation="",
        )

    monkeypatch.setattr(adcs, "load_finding", fake_load_finding)

    results, findings = adcs.adcs_check(
        "192.0.2.1",
        "example.test",
        "user",
        "password",
    )

    assert results["ESC1"] == ["VulnerableTemplate"]
    assert results["ESC8"] == ["MOLLYSEC-ROOT-CA"]
    assert results["ESC15"] == ["VulnerableTemplate"]
    assert results["ESC17"] == ["VulnerableTemplate"]
    assert [finding.id for finding in findings] == [
        "ADCS-ESC1",
        "ADCS-ESC8",
        "ADCS-ESC15",
        "ADCS-ESC17",
    ]
    assert loaded_findings == [
        "ADCS-ESC1", "ADCS-ESC8", "ADCS-ESC15", "ADCS-ESC17",
    ]


def test_adcs_check_generates_findings_for_supported_template_and_ca_vectors(monkeypatch):
    output = """Certificate Authorities
  0
    CA Name : Example-CA
    [!] Vulnerabilities
      ESC6 : Requester can specify SAN.
      ESC7 : User has dangerous CA permissions.
      ESC8 : Web enrollment is enabled.
      ESC11 : Encryption is not enforced for ICPR requests.
      ESC16 : Security extension is disabled.
Certificate Templates
  0
    Template Name : Example-Template
    [!] Vulnerabilities
      ESC2 : Template can be used for any purpose.
      ESC3 : Template has Certificate Request Agent EKU set.
      ESC4 : User has dangerous permissions.
      ESC9 : Template has no security extension.
      ESC10 : Weak certificate mapping.
      ESC13 : Issuance policy is linked to a group.
      ESC15 : Version 1 template accepts application policies.
      ESC17 : Template allows server authentication.
"""
    monkeypatch.setattr(adcs, "run_check", lambda *_args: output)
    monkeypatch.setattr(adcs, "load_finding", load_finding)

    results, findings = adcs.adcs_check("dc", "example.test", "user", "password")

    assert all(results[esc] == ["Example-CA"] for esc in (
        "ESC6", "ESC7", "ESC8", "ESC11", "ESC16",
    ))
    assert all(results[esc] == ["Example-Template"] for esc in (
        "ESC2", "ESC3", "ESC4", "ESC9", "ESC10", "ESC13", "ESC15", "ESC17",
    ))
    assert {finding.id for finding in findings} == {
        f"ADCS-{esc}" for esc in (
            "ESC2", "ESC3", "ESC4", "ESC6", "ESC7", "ESC8", "ESC9",
            "ESC10", "ESC11", "ESC13", "ESC15", "ESC16", "ESC17",
        )
    }
    ca_findings = {
        finding.id: finding for finding in findings if finding.id in {
            "ADCS-ESC6", "ADCS-ESC7", "ADCS-ESC8", "ADCS-ESC11", "ADCS-ESC16",
        }
    }
    assert all(
        finding.evidence_table.columns == ("Certification Authority",)
        for finding in ca_findings.values()
    )
    assert all(
        finding.evidence_table.columns == ("Certificate Template",)
        for finding in findings if finding.id not in ca_findings
    )


def test_adcs_commentary_counts_unique_templates(monkeypatch):
    output = """Certificate Templates
    Template Name : First
    [!] Vulnerabilities
      ESC1 : Issue.
      ESC15 : Issue.
    Template Name : Second
    [!] Vulnerabilities
      ESC1 : Issue.
"""
    monkeypatch.setattr(adcs, "run_check", lambda *_args: output)
    monkeypatch.setattr(adcs, "load_finding", load_finding)
    _, findings = adcs.adcs_check("dc", "example.test", "user", "password")
    by_id = {finding.id: finding for finding in findings}
    commentary = " ".join(by_id["ADCS-ESC1"].commentary.split())
    assert "the certificate templates `First` and `Second` as affected" in commentary
    commentary = " ".join(by_id["ADCS-ESC15"].commentary.split())
    assert "the certificate template `First` as potentially affected" in commentary
    assert all(not finding.show_evidence for finding in findings)
    assert "Patch status" in by_id["ADCS-ESC15"].commentary_note
    assert all(finding.commentary_note_after_evidence for finding in findings)
