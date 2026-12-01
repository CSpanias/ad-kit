"""
Checks for the status of built-in Active Directory accounts.
"""

from typing import TypedDict

from ad_kit.checks.ldap import domain_sid, sid_entries
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import load_finding, load_finding_definition
from ad_kit.reporting.results import record_incomplete


class BuiltinAccountResult(TypedDict):
    rid: int
    account_name: str
    enabled: bool | None
    user_account_control: int | None


def _account_status(
    attributes: dict[str, list[bytes]],
) -> tuple[str, int]:
    names = attributes.get("samaccountname", [])
    controls = attributes.get("useraccountcontrol", [])
    if len(names) != 1 or len(controls) != 1:
        raise ValueError("LDAP did not return a unique account name and status.")
    name = names[0].decode("utf-8").strip()
    control = controls[0].decode("ascii").strip()
    if not name or not control.isascii() or not control.isdecimal():
        raise ValueError("LDAP returned an invalid account name or status.")
    flags = int(control)
    if flags > 0xFFFFFFFF:
        raise ValueError("LDAP returned an invalid account status.")
    return name, flags


def builtin_accounts_check(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> tuple[dict[str, BuiltinAccountResult], list[Finding]]:
    """
    Check whether the built-in Administrator and Guest accounts are enabled.

    The returned account SID is validated against the well-known RID, so the
    check does not mistake an unrelated account with the same name for a
    built-in account.
    """

    accounts: dict[str, BuiltinAccountResult] = {}
    try:
        sid = domain_sid("builtin-account-domain-sid", dc_ip, domain, username, password)
    except CheckExecutionError as exc:
        record_incomplete("Built-in accounts", dc_ip, str(exc))
        return {
            "administrator": {
                "rid": 500, "account_name": "Unknown", "enabled": None,
                "user_account_control": None,
            },
            "guest": {
                "rid": 501, "account_name": "Unknown", "enabled": None,
                "user_account_control": None,
            },
        }, []

    targets = (
        ("administrator", 500),
        ("guest", 501),
    )
    try:
        entries = sid_entries(
            "builtin-account-status", dc_ip, domain, username, password,
            [f"{sid}-{rid}" for _, rid in targets], ["sAMAccountName", "userAccountControl"],
        )
        search_error = None
    except CheckExecutionError as exc:
        entries = {}
        search_error = str(exc)

    for account_key, rid in targets:
        account_sid = f"{sid}-{rid}"
        try:
            if search_error is not None:
                raise ValueError(search_error)
            if account_sid not in entries:
                raise ValueError("LDAP did not return the built-in account.")
            returned_name, control = _account_status(entries[account_sid])
        except ValueError as exc:
            record_incomplete("Built-in account", account_sid, str(exc))
            accounts[account_key] = {
                "rid": rid, "account_name": "Unknown", "enabled": None,
                "user_account_control": None,
            }
            continue

        accounts[account_key] = {
            "rid": rid,
            "account_name": returned_name,
            "enabled": not bool(control & 2),
            "user_account_control": control,
        }

    findings: list[Finding] = []
    administrator = accounts["administrator"]
    guest = accounts["guest"]
    definition = load_finding_definition("privileged_excessive", "PRIV-004")

    if administrator["enabled"] is True:
        finding = load_finding("privileged_excessive", "PRIV-004")
        finding.commentary_note_after_evidence = True
        name_is_administrator = administrator["account_name"].casefold() == "administrator"
        guidance = definition["name_guidance"][
            "administrator" if name_is_administrator else "other"
        ]
        finding.remediation = finding.remediation.strip() + "\n" + guidance["remediation"]
        rid_label = "relative identifier (RID)" if name_is_administrator else "RID"
        finding.evidence_table = EvidenceTable(
            f"The built-in Administrator account with {rid_label} 500 was enabled:",
            ("Account", "sAMAccountName"),
            [("Administrator", administrator["account_name"])],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

    if guest["enabled"] is True:
        finding = load_finding("privileged_excessive", "PRIV-003")
        finding.commentary_note_after_evidence = True
        finding.evidence_table = EvidenceTable(
            "The built-in Guest account with relative identifier (RID) 501 was enabled:",
            ("Account", "sAMAccountName"),
            [("Guest", guest["account_name"])],
        )
        finding.evidence_in_commentary = True
        findings.append(finding)

    if findings:
        enabled = [
            f"`{account['account_name']}` (RID {account['rid']})"
            for account in (guest, administrator) if account["enabled"] is True
        ]
        account_status = (
            f"the accounts {' and '.join(enabled)}, confirming that both were enabled"
            if len(enabled) == 2 else
            f"the account {enabled[0]}, confirming that it was enabled"
        )
        method = definition["account_method"].format(
            operator=username, account_status=account_status,
        )
        for finding in findings:
            finding.commentary = finding.commentary.format(
                account_context=definition["account_context"], account_method=method,
            )
            finding.show_evidence = False

    return accounts, findings
