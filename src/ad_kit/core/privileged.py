"""
Privileged account enumeration helpers.

This module provides shared functionality for retrieving membership of 
privileged Active Directory groups.

Functions implemented within this module are intended to support assessment 
checks requiring identification of privileged users and groups, including 
privilege assignment reviews, Kerberoasting analysis, delegation review, and
other privilege-related security assessments.
"""


from dataclasses import dataclass
from typing import Literal

from impacket.ldap.ldap import LDAPConnection, LDAPSessionError
from impacket.ldap.ldapasn1 import SearchResultEntry, SimplePagedResultsControl
from impacket.ldap.ldaptypes import LDAP_SID
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.checks.ldap import (
    _sid_text,
    domain_base_dn,
    domain_scope_control,
    escape_ldap_filter,
    ldap_attributes,
    verify_ldap_identity,
)
from ad_kit.core.checks import CheckEvidence, append_captured_evidence, get_evidence_dir
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.util import require_session

PRIVILEGED_GROUPS = (
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "DNSAdmins",
    "Account Operators",
    "Backup Operators",
    "Server Operators",
    "Cert Publishers",
    "Exchange Windows Permissions",
)

_EVIDENCE_NAME = "privileged-groups"
_LDAP_TIMEOUT_SECONDS = 30
# OID for the LDAP_MATCHING_RULE_IN_CHAIN rule; applied to memberOf so AD walks
# the full nested-group chain server-side instead of returning only direct members.
_NESTED_MATCH_RULE = "1.2.840.113556.1.4.1941"


@dataclass(frozen=True)
class PrivilegedMember:
    name: str
    kind: Literal["user", "computer", "group", "other"]
    sid: str | None


def _single_text(attributes: dict[str, list[bytes]], name: str, *, required: bool = True) -> str:
    values = attributes.get(name, [])
    if not values and not required:
        return ""
    if len(values) != 1 or not values[0]:
        raise ValueError(f"LDAP returned an invalid {name} attribute.")
    return values[0].decode("utf-8")


def _group_rid(attributes: dict[str, list[bytes]]) -> int:
    values = attributes.get("objectsid", [])
    if len(values) != 1:
        raise ValueError("LDAP returned a group without a unique SID.")
    data = values[0]
    if len(data) < 12 or data[0] != 1 or len(data) != 8 + 4 * data[1] or data[1] == 0:
        raise ValueError("LDAP returned a malformed group SID.")
    return int(LDAP_SID(data=data).formatCanonical().rsplit("-", 1)[-1])


def _entry_name(entry: SearchResultEntry) -> tuple[str, PrivilegedMember, int | None]:
    attributes = ldap_attributes(entry)
    dn = str(entry["objectName"])
    if not dn:
        raise ValueError("LDAP returned a member without a distinguished name.")
    classes = [value.decode("utf-8").casefold() for value in attributes.get("objectclass", [])]
    if not classes:
        raise ValueError("LDAP returned a member without an object class.")
    kind: Literal["user", "computer", "group", "other"]
    if "computer" in classes:
        kind = "computer"
    elif "group" in classes:
        kind = "group"
    elif "user" in classes:
        kind = "user"
    else:
        kind = "other"
    name = (
        _single_text(attributes, "cn", required=False)
        if "group" in classes else _single_text(attributes, "samaccountname", required=False)
    )
    name = name or _single_text(attributes, "cn", required=False) or dn
    primary = _single_text(attributes, "primarygroupid", required=False)
    if primary and not primary.isdecimal():
        raise ValueError("LDAP returned an invalid primary group ID.")
    sid_values = attributes.get("objectsid", [])
    if len(sid_values) > 1:
        raise ValueError("LDAP returned a member with multiple SIDs.")
    sid = _sid_text(sid_values[0]) if sid_values else None
    return dn, PrivilegedMember(name, kind, sid), int(primary) if primary else None


def get_privileged_group_members_with_types(
    dc_ip: str,
    username: str,
    password: str,
) -> tuple[dict[str, list[str]], dict[str, list[PrivilegedMember]]]:
    """
    Retrieve privileged-group member names and object types.

    Returns:
        Group-to-name and group-to-typed-member mappings.
    """

    session_data = require_session()

    excluded_users = {
        user.casefold()
        for user in session_data.get("excluded_users", [])
    }

    groups: dict[str, list[str]] = {group: [] for group in PRIVILEGED_GROUPS}
    typed_members: dict[str, list[PrivilegedMember]] = {group: [] for group in PRIVILEGED_GROUPS}
    domain = session_data["domain"].rstrip(".")
    evidence = [
        f"Target: {dc_ip}",
        "Bind: authenticated NTLM/SASL; password not recorded",
        "Membership: direct, nested (LDAP_MATCHING_RULE_IN_CHAIN), "
        "and primary-group members",
    ]
    connection = None
    stage = "connection"
    try:
        base_dn = domain_base_dn(domain)
        connection = LDAPConnection(f"ldap://{domain}", baseDN=base_dn, dstIp=dc_ip)
        # Impacket does not expose a timeout for its LDAP socket.
        connection._socket.settimeout(_LDAP_TIMEOUT_SECONDS)
        stage = "authentication"
        connection.login(user=username, password=password, domain=domain)
        identity = verify_ldap_identity(connection, username)
        evidence.append(f"Bind response: authenticated as {ascii(identity)}")

        def search(search_filter: str, attributes: list[str], *, base: str = base_dn,
                   scope: int = 2) -> list[SearchResultEntry]:
            nonlocal stage
            stage = f"LDAP search ({search_filter})"
            evidence.append(
                f"Search base: {ascii(base)}; filter: {ascii(search_filter)}; "
                f"attributes: {', '.join(attributes)}"
            )
            rows = connection.search(
                searchBase=base,
                scope=scope,
                searchFilter=search_filter,
                attributes=attributes,
                sizeLimit=0,
                searchControls=[
                    SimplePagedResultsControl(criticality=True, size=1000),
                    domain_scope_control(),
                ],
            )
            entries = []
            for row in rows:
                if not isinstance(row, SearchResultEntry):
                    raise ValueError(f"Unexpected LDAP search response: {type(row).__name__}.")
                entries.append(row)
            evidence.append(f"Search response: {len(entries)} entries")
            return entries

        group_filter = "(&(objectClass=group)(|" + "".join(
            f"(cn={escape_ldap_filter(group)})" for group in PRIVILEGED_GROUPS
        ) + "))"
        found = search(group_filter, ["cn", "objectSid"])
        expected_names = {group.casefold(): group for group in PRIVILEGED_GROUPS}
        group_dns: dict[str, str] = {}
        group_rids: dict[int, list[str]] = {}

        for row in found:
            attributes = ldap_attributes(row)
            cn = _single_text(attributes, "cn")
            group = expected_names.get(cn.casefold())
            dn = str(row["objectName"])
            if group is None or group in group_dns or not dn:
                raise ValueError("LDAP returned an unexpected or duplicate privileged group.")
            group_dns[group] = dn
            group_rids.setdefault(_group_rid(attributes), []).append(group)

        # One pass per group: LDAP_MATCHING_RULE_IN_CHAIN makes the directory
        # server walk the member/memberOf chain itself, so the result already
        # covers direct members and members nested through any number of groups.
        for group, dn in group_dns.items():
            nested_filter = f"(memberOf:{_NESTED_MATCH_RULE}:={escape_ldap_filter(dn)})"
            members = search(nested_filter, ["sAMAccountName", "cn", "objectClass", "objectSid"])
            for row in members:
                _, member, _ = _entry_name(row)
                if member.name.casefold() not in excluded_users:
                    typed_members[group].append(member)

        if group_rids:
            primary_filter = "(|" + "".join(
                f"(primaryGroupID={rid})" for rid in group_rids
            ) + ")"
            members = search(
                primary_filter, ["sAMAccountName", "cn", "objectClass", "primaryGroupID", "objectSid"]
            )
            for row in members:
                _, member, primary = _entry_name(row)
                if primary is None:
                    raise ValueError("LDAP returned a primary-group member without a RID.")
                if member.name.casefold() not in excluded_users:
                    for group in group_rids.get(primary, []):
                        typed_members[group].append(member)

        for group in groups:
            typed_members[group] = sorted(
                set(typed_members[group]), key=lambda member: (member.name, member.kind, member.sid or "")
            )
            groups[group] = sorted({member.name for member in typed_members[group]})
            evidence.append(f"Group: {group}; members: {len(groups[group])}")
            evidence.extend(f"  {ascii(member)}" for member in groups[group])
        for group, members in typed_members.items():
            if members:
                evidence.append(f"Group member details: {group}")
                evidence.extend(
                    f"  {ascii(member.name)}; type: {member.kind}; SID: {member.sid or 'not returned'}"
                    for member in members
                )
    except (LDAPSessionError, OSError, SSL.Error, EOFError, PyAsn1Error, ValueError) as exc:
        if isinstance(exc, TimeoutError):
            message = f"Privileged group {stage} timed out after {_LDAP_TIMEOUT_SECONDS} seconds."
        else:
            message = str(exc)
        if password:
            message = message.replace(password, "[REDACTED]")
        evidence.append(f"Error: {type(exc).__name__}: {message}")
        output = "\n".join(evidence)
        if password:
            output = output.replace(password, "[REDACTED]")
        (get_evidence_dir() / f"{_EVIDENCE_NAME}.txt").write_text(output + "\n", encoding="utf-8")
        append_captured_evidence([CheckEvidence(_EVIDENCE_NAME, [], output, "")])
        raise CheckExecutionError(_EVIDENCE_NAME, [], stderr=message) from None
    finally:
        if connection is not None:
            connection.close()

    output = "\n".join(evidence)
    if password:
        output = output.replace(password, "[REDACTED]")
    (get_evidence_dir() / f"{_EVIDENCE_NAME}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(_EVIDENCE_NAME, [], output, "")])
    return groups, typed_members


def get_privileged_group_members(
    dc_ip: str,
    username: str,
    password: str,
) -> dict[str, list[str]]:
    """Retrieve the names of members of monitored privileged groups."""
    groups, _ = get_privileged_group_members_with_types(dc_ip, username, password)
    return groups


def get_privileged_users(
    dc_ip: str,
    username: str,
    password: str,
) -> set[str]:
    """
    Retrieve all members of privileged Active Directory groups.
    """

    groups = get_privileged_group_members(
        dc_ip,
        username,
        password,
    )

    users: set[str] = set()

    for members in groups.values():

        users.update(user.casefold() for user in members)

    return users


def get_account_privileged_groups(
    dc_ip: str, username: str, password: str, accounts: list[str]
) -> dict[str, list[str]]:
    """Return direct, nested, and primary-group memberships keyed by case-folded account name."""
    wanted = {account.casefold() for account in accounts}
    memberships: dict[str, list[str]] = {}
    for group, members in get_privileged_group_members(dc_ip, username, password).items():
        for member in members:
            key = member.casefold()
            if key in wanted:
                memberships.setdefault(key, []).append(group)
    return memberships