"""
Active Directory Certificate Services (AD CS) assessment checks.

This module implements checks relating to ADCS misconfigurations.

Checks implemented within this module are intended to identify certificate 
templates and Certification Authorities vulnerable to known ESC attack paths.
"""


import re

from ad_kit.core.checks import run_check
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import load_finding
from ad_kit.core.util import count_form

SUPPORTED_ESC_FINDINGS = {
    "ESC1": "ADCS-ESC1",
    "ESC2": "ADCS-ESC2",
    "ESC3": "ADCS-ESC3",
    "ESC4": "ADCS-ESC4",
    "ESC6": "ADCS-ESC6",
    "ESC7": "ADCS-ESC7",
    "ESC8": "ADCS-ESC8",
    "ESC9": "ADCS-ESC9",
    "ESC10": "ADCS-ESC10",
    "ESC11": "ADCS-ESC11",
    "ESC13": "ADCS-ESC13",
    "ESC15": "ADCS-ESC15",
    "ESC16": "ADCS-ESC16",
    "ESC17": "ADCS-ESC17",
}

SUPPORTED_ESC_CLASSES = (
    "ESC1",
    "ESC2",
    "ESC3",
    "ESC4",
    "ESC6",
    "ESC7",
    "ESC8",
    "ESC9",
    "ESC10",
    "ESC11",
    "ESC13",
    "ESC15",
    "ESC16",
    "ESC17",
)

CA_LEVEL_ESC_CLASSES = {"ESC6", "ESC7", "ESC8", "ESC11", "ESC16"}


def adcs_check(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> tuple[dict, list[Finding]]:
    """
    Assess Active Directory Certificate Services (AD CS) configurations.

    Args:
        dc_ip:
            Domain Controller IP address.

        domain:
            Active Directory domain.

        username:
            Domain username.

        password:
            Domain password.

    Returns:
        A tuple containing:

        - Parsed AD CS results.
        - Generated findings.
    """

    results = {
        esc: []
        for esc in SUPPORTED_ESC_CLASSES
    }

    findings: list[Finding] = []

    output = run_check(
        "adcs-find",
        [
            "certipy", "find",
            "-u", f"{username}@{domain}",
            "-p", password,
            "-dc-ip", dc_ip,
            "-stdout", "-vuln",
        ],
    )

    current_template = None
    current_ca = None
    in_vulnerabilities = False

    for line in output.splitlines():

        line = line.strip()

        #-----------------------------------------------------------------------
        # Extract template names
        #-----------------------------------------------------------------------
        if line.startswith("Template Name"):

            try:
                current_template = line.split(":", 1)[1].strip()
                current_ca = None
                in_vulnerabilities = False

            except IndexError:
                continue

        #-----------------------------------------------------------------------
        # Extract Certificate Authorities
        #-----------------------------------------------------------------------
        elif line.startswith("CA Name"):

            try:
                current_ca = line.split(":", 1)[1].strip()
                current_template = None
                in_vulnerabilities = False

            except IndexError:
                continue

        #-----------------------------------------------------------------------
        # Extract ESC-related vulnerabilities
        #-----------------------------------------------------------------------
        elif line == "[!] Vulnerabilities":
            in_vulnerabilities = True
            continue

        elif line.startswith(("[*]", "[!]")):
            in_vulnerabilities = False
            continue

        if not in_vulnerabilities:
            continue

        vulnerability = re.match(r"^(ESC\d+)\s*:", line)
        if vulnerability is None:
            continue

        esc = vulnerability.group(1).upper()
        if esc not in results:
            continue

        asset = current_ca if esc in CA_LEVEL_ESC_CLASSES else current_template
        if asset and asset not in results[esc]:
            results[esc].append(asset)

    #---------------------------------------------------------------------------
    # Build findings from parsed vulnerabilities
    #---------------------------------------------------------------------------
    for esc, finding_id in SUPPORTED_ESC_FINDINGS.items():

        if not results[esc]:
            continue

        assets = sorted(set(results[esc]))
        names = [f"`{asset}`" for asset in assets]
        named_objects = (
            " and ".join(names) if len(names) <= 2
            else ", ".join(names[:-1]) + ", and " + names[-1]
        )
        is_ca = esc in CA_LEVEL_ESC_CLASSES
        object_type = count_form(
            len(assets),
            "certification authority" if is_ca else "certificate template",
            "certification authorities" if is_ca else "certificate templates",
        )
        finding = load_finding("adcs", finding_id)
        finding.commentary = finding.commentary.format(
            operator=username, affected_objects=f"the {object_type} {named_objects}",
        )
        finding.commentary_note_after_evidence = True

        if is_ca:
            kind = count_form(len(assets), "Certification Authority", "Certification Authorities")
            column = "Certification Authority"
        else:
            kind = count_form(len(assets), "certificate template", "certificate templates")
            column = "Certificate Template"
        finding.evidence_table = EvidenceTable(
            f"The following {kind} {count_form(len(assets), 'was', 'were')} identified "
            f"as vulnerable to {esc}:",
            (column,),
            [(asset,) for asset in assets],
        )
        finding.evidence_in_commentary = True
        finding.show_evidence = False

        findings.append(finding)

    return results, findings