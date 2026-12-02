"""
DNS-related assessment checks.

This module implements checks relating to Active Directory-integrated DNS 
(ADIDNS) permissions.

Checks implemented within this module are intended to identify situations where 
authenticated users are permitted to create DNS records within ADIDNS zones.
"""

import secrets
import socket
import struct

from ad_kit.checks.ldap import authenticated_ldap_search, domain_base_dn, ldap_attributes
from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    get_evidence_dir,
    run_check,
    warn_test_artifact_remaining,
)
from ad_kit.core.exceptions import ADKitError, CheckExecutionError
from ad_kit.core.finding import Finding
from ad_kit.core.findings import load_finding
from ad_kit.reporting.results import record_incomplete


def _confirm_dns_record(
    dc_ip: str, domain: str, username: str, password: str, name: str, address: str
) -> bool:
    """Read the exact dnsNode in bloodyAD's default domain DNS partition."""
    base = domain_base_dn(domain)
    zone = domain.rstrip(".")
    dn = f"DC={name},DC={zone},CN=MicrosoftDNS,DC=DomainDnsZones,{base}"
    entries, _ = authenticated_ldap_search(
        "dns-record-query", dc_ip, domain, username, password,
        "(objectClass=dnsNode)", ["dnsRecord", "dNSTombstoned"],
        search_base=dn, scope=0,
    )
    if len(entries) != 1 or str(entries[0]["objectName"]).casefold() != dn.casefold():
        raise ValueError("LDAP did not return the expected DNS record.")
    attributes = ldap_attributes(entries[0])
    if any(value.upper() == b"TRUE" for value in attributes.get("dnstombstoned", [])):
        raise ValueError("The DNS node is tombstoned.")
    records = attributes.get("dnsrecord", [])
    addresses = []
    for record in records:
        if len(record) < 24:
            raise ValueError("LDAP returned a malformed DNS record.")
        data_length, record_type = struct.unpack_from("<HH", record)
        if len(record) != 24 + data_length:
            raise ValueError("LDAP returned a malformed DNS record.")
        if record_type == 1:
            if data_length != 4:
                raise ValueError("LDAP returned a malformed DNS A record.")
            addresses.append(socket.inet_ntoa(record[24:]))
    confirmed = address in addresses
    output = (
        f"Target DC: {dc_ip}\n"
        f"Method: authenticated LDAP base search\n"
        f"Record: {name}.{zone}\n"
        f"A values: {', '.join(addresses) if addresses else 'none'}\n"
        f"Result: {'confirmed' if confirmed else 'expected address not found'}"
    )
    (get_evidence_dir() / "dns-record-confirm.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence("dns-record-confirm", [], output, "")])
    return confirmed


def dns_record_creation_check(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> tuple[dict, list[Finding]]:
    """
    Check whether authenticated users can create DNS records within ADIDNS 
    zones.

    A temporary DNS record is created and removed to verify whether standard 
    domain users possess sufficient permissions to modify DNS data.

    Args:
        dc_ip:
            Domain Controller IP address.

        domain:
            Active Directory domain name.

        username:
            Domain username.

        password:
            Domain password.

    Returns:
        A tuple containing:

        - Parsed DNS permission results for display.
        - Generated findings.
    """

    findings: list[Finding] = []

    record_name = f"ad-kit-{secrets.token_hex(4)}"
    record_ip = "192.0.2.1"

    results = {
        "dns_record_creation": False,
        "record_name": f"{record_name}.{domain}",
        "record_ip": record_ip,

        "confirmation_status": "incomplete",
        "record_deleted": False,
        "cleanup_method": "None",
    }

    output = run_check(
        "dns-record-create",
        [
            "bloodyAD",
            "-u", username,
            "-p", password,
            "-d", domain,
            "--dc-ip", dc_ip,
            "add",
            "dnsRecord",
            record_name,
            record_ip,
        ],
    )

    if "successfully added" in output.lower():

        results["dns_record_creation"] = True

        finding = load_finding("dns_records", "DNS-001")
        finding.commentary_note_after_evidence = True
        finding.evidence_in_commentary = True
        finding.show_evidence_heading = False

        finding.evidence.append(
            f"DNS record `{record_name}.{domain}` was created."
        )

        findings.append(finding)

        try:
            try:
                confirmed = _confirm_dns_record(
                    dc_ip, domain, username, password, record_name, record_ip
                )
            except (CheckExecutionError, ValueError) as exc:
                record_incomplete("DNS record confirmation", results["record_name"], str(exc))
                finding.evidence.append(
                    f"LDAP confirmation of `{results['record_name']}` was not completed."
                )
            else:
                if confirmed:
                    results["confirmation_status"] = "confirmed"
                    finding.evidence.append(
                        f"LDAP confirmed an A record for `{results['record_name']}` "
                        f"with address `{record_ip}`."
                    )
                else:
                    results["confirmation_status"] = "unconfirmed"
                    finding.evidence.append(
                        f"LDAP did not confirm the expected A record for "
                        f"`{results['record_name']}`."
                    )
                    record_incomplete(
                        "DNS record confirmation", results["record_name"],
                        "The expected A record was not confirmed; see dns-record-confirm.txt.",
                    )
        finally:
            try:
                remove_output = run_check(
                    "dns-record-remove",
                    [
                        "bloodyAD",
                        "-u", username,
                        "-p", password,
                        "-d", domain,
                        "--dc-ip", dc_ip,
                        "remove",
                        "dnsRecord",
                        record_name,
                        record_ip,
                    ],
                )
            except (ADKitError, KeyboardInterrupt):
                warn_test_artifact_remaining(
                    "DNS record", results["record_name"], "dns-record-create"
                )
                raise

            if "successfully removed" in remove_output.lower():
                results["record_deleted"] = True
                results["cleanup_method"] = "Standard User"
                finding.evidence.append(
                    "The temporary DNS record was successfully removed following testing."
                )
            else:
                warn_test_artifact_remaining(
                    "DNS record", results["record_name"], "dns-record-create"
                )
                finding.evidence.append(
                    "Removal of the temporary DNS record using the standard user account "
                    "was not confirmed."
                )
                results["cleanup_method"] = "Domain Admin Required"

    return results, findings