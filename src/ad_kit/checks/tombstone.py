"""Checks for Standard User access to deleted Active Directory objects."""

from typing import TypedDict

from ad_kit.checks.ldap import (
    LDAPQueryError,
    authenticated_ldap_search,
    domain_base_dn,
    ldap_attributes,
)
from ad_kit.core.exceptions import CheckExecutionError


class TombstoneResult(TypedDict):
    dc_hostname: str
    deleted_objects: int | None
    sam_account_names: list[str]
    status: str


def tombstone_check(
    dc_ip: str,
    username: str,
    password: str,
    domain: str,
) -> TombstoneResult:
    """Query deleted objects on a Domain Controller without modifying them."""
    name = f"tombstone-{dc_ip.replace(':', '-')}"
    try:
        rows, hostname = authenticated_ldap_search(
            name, dc_ip, domain, username, password, "(isDeleted=TRUE)",
            ["sAMAccountName", "description", "name", "isDeleted", "lastKnownParent"],
            deleted_objects=True,
        )
    except LDAPQueryError as exc:
        if exc.stage != "search" or exc.ldap_code not in (32, 50):
            raise
        return {
            "dc_hostname": exc.hostname,
            "deleted_objects": None,
            "sam_account_names": [],
            "status": "Container not found" if exc.ldap_code == 32 else "Access denied",
        }

    deleted_base = f"CN=Deleted Objects,{domain_base_dn(domain)}".casefold()
    accounts = []
    count = 0
    try:
        for row in rows:
            if str(row["objectName"]).casefold() == deleted_base:
                continue
            count += 1
            values = ldap_attributes(row).get("samaccountname", [])
            if len(values) > 1:
                raise ValueError("A deleted object has multiple account names.")
            if values:
                account = values[0].decode("utf-8")
                if not account:
                    raise ValueError("A deleted object has an empty account name.")
                accounts.append(account)
    except ValueError as exc:
        message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        raise CheckExecutionError(name, [], stderr=message) from None

    return {
        "dc_hostname": hostname,
        "deleted_objects": count if rows else None,
        "sam_account_names": accounts,
        "status": (
            "Enumerated" if count else "No deleted objects" if rows else "Container not found"
        ),
    }
