"""
Privileged account enumeration helpers.

This module provides shared functionality for retrieving membership of 
privileged Active Directory groups.

Functions implemented within this module are intended to support assessment 
checks requiring identification of privileged users and groups, including 
privilege assignment reviews, Kerberoasting analysis, delegation review, and
other privilege-related security assessments.
"""


import re

from impacket.ldap.ldap import LDAPConnection, LDAPSessionError
from impacket.ldap.ldapasn1 import SearchResultEntry, SimplePagedResultsControl
from impacket.ldap.ldaptypes import LDAP_SID
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.checks.ldap import (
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
_MEMBER_RANGE = re.compile(r"member;range=(\d+)-(\d+|\*)", re.IGNORECASE)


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


def _entry_name(entry: SearchResultEntry) -> tuple[str, str, int | None]:
    attributes = ldap_attributes(entry)
    dn = str(entry["objectName"])
    if not dn:
        raise ValueError("LDAP returned a member without a distinguished name.")
    classes = [value.decode("utf-8").casefold() for value in attributes.get("objectclass", [])]
    if not classes:
        raise ValueError("LDAP returned a member without an object class.")
    name = (
        _single_text(attributes, "cn", required=False)
        if "group" in classes else _single_text(attributes, "samaccountname", required=False)
    )
    name = name or _single_text(attributes, "cn", required=False) or dn
    primary = _single_text(attributes, "primarygroupid", required=False)
    if primary and not primary.isdecimal():
        raise ValueError("LDAP returned an invalid primary group ID.")
    return dn, name, int(primary) if primary else None


def get_privileged_group_members(
    dc_ip: str,
    username: str,
    password: str,
) -> dict[str, list[str]]:
    """
    Retrieve members of privileged Active Directory groups.

    Returns:
        Dictionary containing privileged groups and their members.
    """

    session_data = require_session()

    excluded_users = {
        user.casefold()
        for user in session_data.get("excluded_users", [])
    }

    groups: dict[str, list[str]] = {group: [] for group in PRIVILEGED_GROUPS}
    domain = session_data["domain"].rstrip(".")
    evidence = [
        f"Target: {dc_ip}",
        "Bind: authenticated NTLM/SASL; password not recorded",
        "Membership: direct group members and primary-group members; no nested expansion",
    ]
    connection = None
    try:
        base_dn = domain_base_dn(domain)
        connection = LDAPConnection(f"ldap://{domain}", baseDN=base_dn, dstIp=dc_ip)
        connection.login(user=username, password=password, domain=domain)
        identity = verify_ldap_identity(connection, username)
        evidence.append(f"Bind response: authenticated as {ascii(identity)}")

        def search(search_filter: str, attributes: list[str], *, base: str = base_dn,
                   scope: int = 2) -> list[SearchResultEntry]:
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
        found = search(group_filter, ["cn", "objectSid", "member"])
        expected_names = {group.casefold(): group for group in PRIVILEGED_GROUPS}
        group_dns: dict[str, str] = {}
        group_rids: dict[int, list[str]] = {}
        direct: dict[str, tuple[str, set[str]]] = {}

        for row in found:
            attributes = ldap_attributes(row)
            cn = _single_text(attributes, "cn")
            group = expected_names.get(cn.casefold())
            dn = str(row["objectName"])
            if group is None or group in group_dns or not dn:
                raise ValueError("LDAP returned an unexpected or duplicate privileged group.")
            group_dns[group] = dn
            group_rids.setdefault(_group_rid(attributes), []).append(group)

            next_start = 0
            while True:
                member_keys = [
                    key for key in attributes if key == "member" or key.startswith("member;range=")
                ]
                if not member_keys:
                    if next_start:
                        raise ValueError("LDAP omitted a requested group member range.")
                    break
                if len(member_keys) != 1:
                    raise ValueError("LDAP returned inconsistent group member ranges.")
                key = member_keys[0]
                values = attributes[key]
                end: int | None = None
                if key != "member":
                    match = _MEMBER_RANGE.fullmatch(key)
                    if not match or int(match.group(1)) != next_start:
                        raise ValueError("LDAP returned an invalid group member range.")
                    if match.group(2) != "*":
                        end = int(match.group(2))
                        if end < next_start or len(values) != end - next_start + 1:
                            raise ValueError("LDAP returned an incomplete group member range.")
                elif next_start:
                    raise ValueError("LDAP returned an unexpected group member range.")
                for value in values:
                    member_dn = value.decode("utf-8")
                    if not member_dn:
                        raise ValueError("LDAP returned an empty group member DN.")
                    direct.setdefault(member_dn.casefold(), (member_dn, set()))[1].add(group)
                if end is None:
                    break
                next_start = end + 1
                ranges = search(
                    "(objectClass=*)", [f"member;range={next_start}-*"], base=dn, scope=0
                )
                if len(ranges) != 1 or str(ranges[0]["objectName"]).casefold() != dn.casefold():
                    raise ValueError("LDAP did not return the requested group member range.")
                attributes = ldap_attributes(ranges[0])

        resolved: set[str] = set()
        if group_dns:
            member_filter = "(|" + "".join(
                f"(memberOf={escape_ldap_filter(dn)})" for dn in group_dns.values()
            ) + "".join(f"(primaryGroupID={rid})" for rid in group_rids) + ")"
            members = search(
                member_filter, ["sAMAccountName", "cn", "objectClass", "primaryGroupID"]
            )
            for row in members:
                dn, name, primary = _entry_name(row)
                key = dn.casefold()
                if key in resolved:
                    raise ValueError("LDAP returned a duplicate group member.")
                memberships = set(direct[key][1]) if key in direct else set()
                if primary is not None:
                    memberships.update(group_rids.get(primary, []))
                if not memberships:
                    raise ValueError("LDAP returned a member without a confirmed group.")
                resolved.add(key)
                if name.casefold() not in excluded_users:
                    for group in memberships:
                        groups[group].append(name)

        missing = [item for key, item in direct.items() if key not in resolved]
        for start in range(0, len(missing), 50):
            batch = missing[start:start + 50]
            batch_dns = {dn.casefold() for dn, _ in batch}
            member_filter = "(|" + "".join(
                f"(distinguishedName={escape_ldap_filter(dn)})" for dn, _ in batch
            ) + ")"
            rows = search(member_filter, ["sAMAccountName", "cn", "objectClass"])
            found_dns = {}
            for row in rows:
                dn, name, _ = _entry_name(row)
                key = dn.casefold()
                if key not in batch_dns or key in found_dns:
                    raise ValueError("LDAP returned an unexpected or duplicate group member.")
                found_dns[key] = name
            for dn, memberships in batch:
                name = found_dns.get(dn.casefold(), dn)
                if name.casefold() not in excluded_users:
                    for group in memberships:
                        groups[group].append(name)

        for group in groups:
            groups[group] = sorted(set(groups[group]))
            evidence.append(f"Group: {group}; members: {len(groups[group])}")
            evidence.extend(f"  {ascii(member)}" for member in groups[group])
    except (LDAPSessionError, OSError, SSL.Error, EOFError, PyAsn1Error, ValueError) as exc:
        message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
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
    """Return direct and primary-group memberships keyed by case-folded account name."""
    wanted = {account.casefold() for account in accounts}
    memberships: dict[str, list[str]] = {}
    for group, members in get_privileged_group_members(dc_ip, username, password).items():
        for member in members:
            key = member.casefold()
            if key in wanted:
                memberships.setdefault(key, []).append(group)
    return memberships