"""
Privileged group assessment checks.

This module implements checks relating to privileged Active Directory group 
membership.

Checks implemented within this module are intended to identify situations where 
a disproportionate number of enabled user accounts hold elevated administrative 
privileges.
"""

from impacket.ldap.ldapasn1 import SearchResultEntry
from pyasn1.error import PyAsn1Error

from ad_kit.checks.ldap import authenticated_ldap_search, ldap_attributes
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import load_finding
from ad_kit.core.privileged import (
    PRIVILEGED_GROUPS,
    get_privileged_group_members,
)
from ad_kit.core.util import count_form, count_text, require_session

PRIVILEGED_GROUP_THRESHOLD = 10.0
ADMIN_COUNT_THRESHOLD = 25.0

ENABLED_USER_FILTER = (
    "(&(sAMAccountType=805306368)"
    "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
)


def _enabled_user_accounts(
    entries: list[SearchResultEntry], excluded_users: set[str]
) -> dict[str, bool]:
    accounts: dict[str, bool] = {}
    seen_names: set[str] = set()
    try:
        for entry in entries:
            attributes = ldap_attributes(entry)
            names = attributes.get("samaccountname", [])
            counts = attributes.get("admincount", [])
            if len(names) != 1 or len(counts) > 1:
                raise ValueError("LDAP returned invalid enabled-user attributes.")
            name = names[0].decode("utf-8").strip()
            admin_count = counts[0].decode("utf-8").strip() if counts else "0"
            if not name or admin_count not in {"0", "1"} or name.casefold() in seen_names:
                raise ValueError("LDAP returned an invalid or duplicate enabled user.")
            seen_names.add(name.casefold())
            if name.casefold() not in excluded_users:
                accounts[name] = admin_count == "1"
    except (ValueError, PyAsn1Error) as exc:
        raise CheckExecutionError("privileged-enabled-users", [], stderr=str(exc)) from None

    if not seen_names:
        raise CheckExecutionError(
            "privileged-enabled-users", [],
            stderr="LDAP returned no readable enabled users; see privileged-enabled-users.txt.",
        )
    if not accounts:
        raise CheckExecutionError(
            "privileged-enabled-users", [],
            stderr="No enabled users remain after applying account exclusions.",
        )
    return accounts


def privileged_excessive_check(
    dc_ip: str,
    username: str,
    password: str,
) -> tuple[dict, list[Finding]]:
    """
    Assess membership of privileged Active Directory groups.

    The check retrieves membership of selected privileged groups and compares 
    membership counts against the number of enabled user accounts in the domain.

    Findings are generated where privileged group membership exceeds the 
    configured assessment threshold.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            Domain username.

        password:
            Domain password.

    Returns:
        A tuple containing:

        - Parsed privileged group results.
        - Generated findings.
    """

    results = {
        "enabled_users": 0,
        "groups": {},
        "admin_count": {
            "member_count": 0,
            "percentage": 0.0,
            "members": [],
        },
    }

    findings: list[Finding] = []

    excessive_groups = []

    session_data = require_session()

    excluded_users = {
        user.casefold()
        for user in session_data.get("excluded_users", [])
    }

    user_entries, _ = authenticated_ldap_search(
        "privileged-enabled-users", dc_ip, session_data["domain"], username, password,
        ENABLED_USER_FILTER, ["sAMAccountName", "adminCount"],
    )
    users = _enabled_user_accounts(user_entries, excluded_users)
    enabled_users = len(users)

    results["enabled_users"] = enabled_users

    # Privileged groups
    group_memberships = (
        get_privileged_group_members(
            dc_ip,
            username,
            password,
        )
    )

    for group in PRIVILEGED_GROUPS:

        members = group_memberships[group]
        member_count = len(members)

        percentage = (
            round((member_count / enabled_users) * 100, 1)
            if enabled_users
            else 0
        )

        results["groups"][group] = {
            "member_count": member_count,
            "percentage": percentage,
            "members": sorted(members),
        }

        # Assessment threshold
        if percentage >= PRIVILEGED_GROUP_THRESHOLD:

            excessive_groups.append((group, member_count, percentage))

    if excessive_groups:

        finding = load_finding("privileged_excessive", "PRIV-001")
        finding.evidence_table = EvidenceTable(
            f"The domain contained {count_text(enabled_users)} enabled user "
            f"{count_form(enabled_users, 'account', 'accounts')} "
            "following exclusion of testing accounts used during the assessment. "
            "The following privileged "
            f"{count_form(len(excessive_groups), 'group', 'groups')} represented a high "
            "proportion of the enabled user population:",
            ("Group", "Members", "% Enabled Users"),
            [
                (group, str(member_count), f"{percentage:.1f}%")
                for group, member_count, percentage in excessive_groups
            ],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

    admin_count_members = {
        name for name, protected in users.items() if protected
    }

    admin_count = len(admin_count_members)
    admin_count_percentage = (
        round((admin_count / enabled_users) * 100, 1)
        if enabled_users
        else 0
    )

    results["admin_count"] = {
        "member_count": admin_count,
        "percentage": admin_count_percentage,
        "members": sorted(admin_count_members),
    }

    if admin_count_percentage >= ADMIN_COUNT_THRESHOLD:

        finding = load_finding("privileged_excessive", "PRIV-002")
        finding.evidence_table = EvidenceTable(
            f"The domain contained {count_text(enabled_users)} enabled user "
            f"{count_form(enabled_users, 'account', 'accounts')} "
            "following exclusion of testing accounts used during the assessment. "
            "The `adminCount=1` attribute can be stale and does not by itself confirm "
            "current privileged access. The attribute was set on the following proportion "
            "of the enabled user population:",
            ("Indicator", "Accounts", "% Enabled Users"),
            [("adminCount=1", str(admin_count), f"{admin_count_percentage:.1f}%")],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

    return results, findings