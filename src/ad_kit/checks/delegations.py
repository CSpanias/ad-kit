"""
Delegation assessment checks.

This module implements checks relating to Active Directory Kerberos delegation.


Checks implemented within this module are intended to identify delegation 
configurations that may facilitate impersonation attacks, privilege escalation, 
or compromise of privileged accounts.
"""

import re
import struct
from typing import TypedDict

from impacket.ldap import ldaptypes

from ad_kit.checks.ldap import (
    _sid_text,
    authenticated_ldap_search,
    ldap_attributes,
    sid_entries,
)
from ad_kit.core.checks import ANSI_ESCAPE_PATTERN, NXC_LDAP_LINE, load_dc_hostnames
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.privileged import get_account_privileged_groups, get_privileged_users
from ad_kit.core.util import count_form, require_session
from ad_kit.reporting.results import record_incomplete

IGNORED_DELEGATION_ACCOUNTS = {
        "azureadkerberos$",
    }

DELEGATION_ROW = re.compile(
    r"^(.*?)\s+(Unconstrained|Constrained w/ Protocol Transition|"
    r"Resource-Based Constrained|Constrained)\s+(.+)$"
)


class DelegationResult(TypedDict):
    unconstrained: list[str]
    protocol_transition: list[str]
    resource_based: list[tuple[str, str]]


def _descriptor_sids(data: bytes) -> set[str]:
    if len(data) < 20 or data[0] != 1:
        raise ValueError("Invalid resource-based delegation security descriptor.")
    control, offset = struct.unpack_from("<H12xI", data, 2)
    if not control & 0x8000 or not control & 4 or offset < 20 or offset + 8 > len(data):
        raise ValueError("Missing resource-based delegation DACL.")
    size, count = struct.unpack_from("<HH", data, offset + 2)
    if size < 8 or offset + size > len(data):
        raise ValueError("Invalid resource-based delegation DACL.")
    pos = offset + 8
    for _ in range(count):
        if pos + 4 > offset + size:
            raise ValueError("Truncated resource-based delegation ACE.")
        ace_size = int.from_bytes(data[pos + 2:pos + 4], "little")
        if ace_size < 4 or pos + ace_size > offset + size:
            raise ValueError("Invalid resource-based delegation ACE.")
        pos += ace_size
    try:
        descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(data=data)
        return {_sid_text(ace["Ace"]["Sid"].getData()) for ace in descriptor["Dacl"].aces}
    except (KeyError, IndexError, TypeError, struct.error) as exc:
        raise ValueError("Could not parse a resource-based delegation ACE.") from exc


def _find_delegation(
    dc_ip: str, domain: str, username: str, password: str
) -> tuple[set[str], set[str], set[tuple[str, str]]]:
    name = "delegation-find"
    query = (
        "(&(|(userAccountControl:1.2.840.113556.1.4.803:=16777216)"
        "(userAccountControl:1.2.840.113556.1.4.803:=524288)"
        "(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))"
        "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
    )
    rows, _ = authenticated_ldap_search(
        name, dc_ip, domain, username, password, query,
        ["sAMAccountName", "userAccountControl", "msDS-AllowedToDelegateTo",
         "msDS-AllowedToActOnBehalfOfOtherIdentity"],
    )
    unconstrained: set[str] = set()
    transition: set[str] = set()
    references: dict[str, set[str]] = {}
    seen: set[str] = set()
    try:
        for row in rows:
            attrs = ldap_attributes(row)
            names, controls = attrs.get("samaccountname", []), attrs.get("useraccountcontrol", [])
            if len(names) != 1 or len(controls) != 1:
                raise ValueError("LDAP returned a delegation entry without unique name and flags.")
            account = names[0].decode("utf-8").strip()
            flags_text = controls[0].decode("ascii").strip()
            if not account or account.casefold() in seen or not flags_text.isdecimal():
                raise ValueError("LDAP returned an invalid or duplicate delegation entry.")
            seen.add(account.casefold())
            flags = int(flags_text)
            if flags > 0xFFFFFFFF or flags & 2:
                raise ValueError("LDAP returned invalid or disabled delegation flags.")
            if flags & 524288 and not flags & 8192:
                unconstrained.add(account)
            if flags & 16777216 and attrs.get("msds-allowedtodelegateto"):
                transition.add(account)
            descriptors = attrs.get("msds-allowedtoactonbehalfofotheridentity", [])
            if len(descriptors) > 1:
                raise ValueError("LDAP returned multiple resource-based delegation descriptors.")
            if descriptors:
                for sid in _descriptor_sids(descriptors[0]):
                    references.setdefault(sid, set()).add(account)
    except (ValueError, KeyError) as exc:
        raise CheckExecutionError(name, [], stderr=str(exc)) from None

    relationships: set[tuple[str, str]] = set()
    sids = sorted(references)
    for start in range(0, len(sids), 50):
        batch = sids[start:start + 50]
        try:
            entries = sid_entries(
                f"delegation-principals-{start // 50 + 1}", dc_ip, domain, username, password,
                batch, ["sAMAccountName", "userAccountControl"],
            )
        except CheckExecutionError as exc:
            for sid in batch:
                record_incomplete("Delegation principal", sid, str(exc))
            continue
        for sid in batch:
            try:
                principal_attrs = entries.get(sid)
                if principal_attrs is None:
                    raise ValueError("LDAP did not return the delegation principal.")
                names = principal_attrs.get("samaccountname", [])
                controls = principal_attrs.get("useraccountcontrol", [])
                if len(names) != 1 or len(controls) > 1:
                    raise ValueError("LDAP returned invalid delegation principal attributes.")
                principal = names[0].decode("utf-8").strip()
                if not principal:
                    raise ValueError("LDAP returned an empty delegation principal.")
                if controls:
                    flag_text = controls[0].decode("ascii").strip()
                    if not flag_text.isdecimal() or int(flag_text) > 0xFFFFFFFF:
                        raise ValueError("LDAP returned invalid delegation principal flags.")
                    if int(flag_text) & 2:
                        continue
                relationships.update((principal, resource) for resource in references[sid])
            except ValueError as exc:
                record_incomplete("Delegation principal", sid, str(exc))
    return unconstrained, transition, relationships


def parse_delegation_output(
    output: str,
) -> tuple[set[str], set[str], set[tuple[str, str]]]:
    unconstrained: set[str] = set()
    protocol_transition: set[str] = set()
    resource_based: set[tuple[str, str]] = set()
    type_column = None
    row_count = 0
    no_entries = False

    for line in ANSI_ESCAPE_PATTERN.sub("", output).splitlines():
        if "Skipping item, cannot process due to error" in line:
            raise CheckExecutionError(
                "delegation-find", [], stderr="NetExec could not process a delegation entry."
            )
        if "[-]" in line:
            if "No entries found!" in line:
                no_entries = True
                continue
            raise CheckExecutionError(
                "delegation-find", [], stderr="NetExec reported an error; see delegation-find.txt."
            )

        match = NXC_LDAP_LINE.match(line)
        if not match:
            continue
        payload = match.group(1).rstrip()
        if "[+]" in payload or "[*]" in payload:
            continue
        if re.match(r"^AccountName\s+AccountType\s+DelegationType\s+DelegationRightsTo", payload):
            type_column = payload.index("AccountType")
            continue
        if type_column is None or re.fullmatch(r"[-\s]+", payload):
            continue

        row = DELEGATION_ROW.fullmatch(payload)
        if row is None:
            raise CheckExecutionError(
                "delegation-find", [], stderr="Could not parse a NetExec delegation table row."
            )
        identity = row.group(1)
        standard_type = re.fullmatch(r"(.+?)\s+(Person|Computer)", identity)
        if standard_type:
            account, account_type = standard_type.groups()
        elif len(identity) > type_column and identity[type_column - 1].isspace():
            account = identity[:type_column].strip()
            account_type = identity[type_column:].strip()
        else:
            parts = re.split(r"\s{2,}", identity, maxsplit=1)
            if len(parts) != 2:
                parts = identity.rsplit(None, 1)
            if len(parts) != 2:
                raise CheckExecutionError(
                    "delegation-find", [], stderr="Could not parse a NetExec delegation account."
                )
            account, account_type = parts
        if not account or not account_type:
            raise CheckExecutionError(
                "delegation-find", [], stderr="Could not parse a NetExec delegation account."
            )
        row_count += 1
        if row.group(2) == "Unconstrained":
            unconstrained.add(account)
        elif row.group(2) == "Constrained w/ Protocol Transition":
            protocol_transition.add(account)
        elif row.group(2) == "Resource-Based Constrained":
            resource_based.add((account, row.group(3).strip()))

    if (type_column is None or not row_count) and not no_entries:
        raise CheckExecutionError(
            "delegation-find", [], stderr="Could not parse the NetExec delegation table."
        )
    if no_entries and row_count:
        raise CheckExecutionError(
            "delegation-find", [], stderr="NetExec returned conflicting delegation results."
        )
    return unconstrained, protocol_transition, resource_based


def delegation_check(
    dc_ip: str,
    username: str,
    password: str,
) -> tuple[DelegationResult, list[Finding]]:
    """
    Assess Active Directory delegation configurations.

    This check identifies unconstrained delegation, constrained delegation with
    protocol transition, and resource-based constrained delegation.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            Domain username.

        password:
            Domain password.

    Returns:
        A tuple containing:

        - Parsed delegation results.
        - Generated findings.
    """

    results: DelegationResult = {
        "unconstrained": [],
        "protocol_transition": [],
        "resource_based": [],
    }

    findings: list[Finding] = []

    privileged_users = get_privileged_users(
        dc_ip,
        username,
        password,
    )

    privileged_unconstrained = []
    privileged_protocol_transition = []

    dc_hostnames = {
        dc.split(".")[0].lower()
        for dc in load_dc_hostnames()
    }

    unconstrained_accounts, protocol_transition_accounts, resource_based = (
        _find_delegation(dc_ip, require_session()["domain"], username, password)
    )
    unconstrained_accounts = {
        account for account in unconstrained_accounts
        if account.lower() not in IGNORED_DELEGATION_ACCOUNTS
        and not (account.endswith("$") and account.rstrip("$").lower() in dc_hostnames)
    }
    protocol_transition_accounts = {
        account for account in protocol_transition_accounts
        if account.lower() not in IGNORED_DELEGATION_ACCOUNTS
    }

    results["unconstrained"] = sorted(unconstrained_accounts)

    if unconstrained_accounts:

        finding = load_finding("delegations", "DELEG-001")
        accounts = sorted(unconstrained_accounts)
        finding.evidence_table = EvidenceTable(
            f"The following {count_form(len(accounts), 'account was', 'accounts were')} "
            "configured with Unconstrained Delegation:",
            ("Account",),
            [(account,) for account in accounts],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

        privileged_unconstrained = [
            account
            for account in unconstrained_accounts
            if account.lower() in privileged_users
        ]

    results["protocol_transition"] = sorted(protocol_transition_accounts)

    if protocol_transition_accounts:

        finding = load_finding("delegations", "DELEG-002")
        accounts = sorted(protocol_transition_accounts)
        finding.evidence_table = EvidenceTable(
            f"The following {count_form(len(accounts), 'account was', 'accounts were')} "
            "configured with Kerberos Constrained Delegation and Protocol Transition:",
            ("Account",),
            [(account,) for account in accounts],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

        privileged_protocol_transition = [
            account
            for account in protocol_transition_accounts
            if account.lower() in privileged_users
        ]

    results["resource_based"] = sorted(resource_based)
    if resource_based:
        finding = load_finding("delegations", "DELEG-004")
        finding.evidence_table = EvidenceTable(
            "LDAP identified the following "
            f"{count_form(len(resource_based), 'relationship', 'relationships')} in "
            "resource-based delegation security descriptors:",
            ("Principal", "Resource"),
            [(principal, resource) for principal, resource in sorted(resource_based)],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

    privileged_delegated_accounts = sorted(
        set(privileged_unconstrained + privileged_protocol_transition)
    )

    if privileged_delegated_accounts:

        try:
            membership = get_account_privileged_groups(
                dc_ip, username, password, privileged_delegated_accounts,
            )
        except CheckExecutionError as exc:
            record_incomplete("Delegation privileged membership", dc_ip, str(exc))
            membership = None

        finding = load_finding("delegations", "DELEG-003")
        finding.evidence_table = EvidenceTable(
            "The following privileged "
            f"{count_form(len(privileged_delegated_accounts), 'account was', 'accounts were')} "
            "configured with a Kerberos delegation mechanism:",
            ("Account", "Delegation Type", "Privileged Group"),
            [
                (
                    account,
                    "Unconstrained and Constrained with Protocol Transition"
                    if account in privileged_unconstrained
                    and account in privileged_protocol_transition
                    else "Unconstrained" if account in privileged_unconstrained
                    else "Constrained with Protocol Transition",
                    "Unknown" if membership is None
                    else ", ".join(membership.get(account.casefold(), [])) or "-",
                )
                for account in privileged_delegated_accounts
            ],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

    for finding in findings:
        if finding.evidence_table is None:
            raise RuntimeError(f"Missing delegation evidence table for {finding.id}")
        singular, plural = (
            ("relationship", "relationships") if finding.id == "DELEG-004"
            else ("account", "accounts")
        )
        format_counted_commentary(
            finding, len(finding.evidence_table.rows), singular, plural, operator=username,
        )
        finding.commentary_note_after_evidence = True

    return results, findings