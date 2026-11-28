"""
Kerberoasting assessment checks.

This module implements checks relating to Active Directory accounts associated 
with Service Principal Names (SPNs).

Checks implemented within this module are intended to identify accounts 
susceptible to Kerberoasting attacks.
"""

import re

from ad_kit.core.checks import run_check
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.privileged import get_account_privileged_groups
from ad_kit.core.util import count_form, count_text, get_artefacts_dir
from ad_kit.reporting.results import record_incomplete


def kerberoast_check(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> tuple[dict, list[Finding]]:
    """
    Identify accounts susceptible to Kerberoasting attacks.

    Accounts associated with Service Principal Names (SPNs) permit retrieval 
    of Kerberos service tickets which may be subjected to offline password 
    cracking.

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

        - Parsed Kerberoasting results.
        - Generated findings.
    """

    results = {
        "account_count": 0,
        "accounts": [],
        "privileged_groups": {},
    }

    findings: list[Finding] = []

    output_file = (
        get_artefacts_dir()
        / "kerberoastable-users.txt"
    )

    credential = f"{domain}/{username}:{password}"
    output = run_check(
        "kerberoast",
        [
            "GetUserSPNs.py",
            credential,
            "-dc-ip", dc_ip,
            "-request",
            "-outputfile", str(output_file),
        ],
        sensitive_values=[credential, password],
        kerberos_dc=dc_ip,
    )

    if "No entries found!" in output:

        return results, findings

    lines = output.splitlines()
    header_index = None
    header = None
    for index, line in enumerate(lines):
        header = re.match(
            r"^ServicePrincipalName\s+(?P<name>Name)\s+(?P<member>MemberOf)\s+PasswordLastSet\b",
            line,
        )
        if header:
            header_index = index
            break
    if header is None or header_index is None:
        raise CheckExecutionError(
            "kerberoast", [], stderr="Could not parse the GetUserSPNs account table."
        )

    account_set: set[str] = set()
    for line in lines[header_index + 1:]:
        if not line.strip():
            if account_set:
                break
            continue
        if line.startswith("-"):
            continue
        if line.startswith("[") or len(line) < header.start("member"):
            break
        account = line[header.start("name"):header.start("member")].strip()
        if account:
            account_set.add(account)

    if not account_set:
        raise CheckExecutionError(
            "kerberoast", [], stderr="The GetUserSPNs account table contained no readable accounts."
        )

    accounts = sorted(account_set)

    results["accounts"] = accounts
    results["account_count"] = len(accounts)

    if accounts:

        # KERB-001
        finding = load_finding("kerberoast", "KERB-001")
        format_counted_commentary(finding, len(accounts), "account", "accounts")

        for account in accounts:

            finding.evidence.append(
                f"Account '{account}' was associated with an SPN."
            )

            finding.evidence.append(
                "A Kerberos service ticket was requested for "
                f"'{account}'."
            )

        finding.evidence.append(
            f"A total of {count_text(len(accounts))} Kerberoastable "
            f"{count_form(len(accounts), 'account was', 'accounts were')} "
            "identified."
        )

        findings.append(finding)

        # KERB-002
        try:
            groups = get_account_privileged_groups(dc_ip, username, password, accounts)
        except CheckExecutionError as exc:
            record_incomplete("Kerberoast privileged membership", "", str(exc))
            results["privileged_groups"] = None
            return results, findings
        results["privileged_groups"] = groups

        privileged_accounts = [
            account
            for account in accounts
            if account.casefold() in groups
        ]

        if privileged_accounts:

            finding = load_finding("kerberoast", "KERB-002")
            format_counted_commentary(finding, len(privileged_accounts), "account", "accounts")

            for account in sorted(privileged_accounts):

                finding.evidence.append(
                    f"Privileged account '{account}' was associated with one "
                    "or more SPNs."
                )

                finding.evidence.append(
                    "A Kerberos service ticket was requested for "
                    f"'{account}'."
                )

                finding.evidence.append(
                    "The account was identified as holding elevated privileges "
                    f"within AD: {', '.join(groups[account.casefold()])}."
                )

            finding.evidence.append(
                f"A total of {count_text(len(privileged_accounts))} privileged "
                "Kerberoastable "
                f"{count_form(len(privileged_accounts), 'account was', 'accounts were')} "
                "identified."
            )

            findings.append(finding)

    return results, findings