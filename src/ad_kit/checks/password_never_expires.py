"""
Accounts configured with non-expiring passwords assessment check.
"""

from ad_kit.checks.passwords import query_password_flag_accounts
from ad_kit.core.finding import Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.util import count_form, count_text


def password_never_expires_check(
    dc_ip: str,
    username: str,
    password: str,
    domain: str,
) -> tuple[dict, list[Finding]]:
    """
    Identify enabled user accounts configured with non-expiring passwords.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            Domain username.

        password:
            Domain password.

        domain:
            Active Directory DNS domain.

    Returns:
        A tuple containing the enabled user account names and generated findings.
    """

    enabled_accounts = query_password_flag_accounts(
        "password-never-expires", dc_ip, domain, username, password, 65536
    )
    results = {
        "accounts": enabled_accounts,
        "account_count": len(enabled_accounts),
    }

    findings: list[Finding] = []
    if enabled_accounts:
        finding = load_finding("password_policy", "PASS-003")
        format_counted_commentary(finding, len(enabled_accounts), "account", "accounts")
        account_phrase = count_form(
            len(enabled_accounts), "account has a password", "accounts have passwords"
        )
        finding.evidence.append(
            f"A total of {count_text(len(enabled_accounts))} enabled user "
            f"{account_phrase} "
            "configured to never expire:"
        )
        finding.evidence.extend(
            f"`{account}`"
            for account in enabled_accounts
        )
        findings.append(finding)

    return results, findings
