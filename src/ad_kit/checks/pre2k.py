"""Assess pre-created computer accounts and their default credentials."""

import hashlib
import os
import re
import struct
import tempfile
from pathlib import Path
from typing import TypedDict

from impacket.krb5 import constants
from impacket.krb5.ccache import CCache, Credential
from impacket.krb5.crypto import InvalidChecksum
from impacket.krb5.kerberosv5 import KerberosError, SessionKeyDecryptionError, getKerberosTGT
from impacket.krb5.types import Principal
from impacket.ldap.ldap import LDAPConnection, LDAPSessionError
from impacket.ldap.ldapasn1 import SearchResultEntry
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.checks.ldap import (
    authenticated_ldap_search,
    domain_base_dn,
    ldap_attributes,
    verify_ldap_identity,
)
from ad_kit.core.checks import CheckEvidence, append_captured_evidence, get_evidence_dir
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.util import count_form, count_text
from ad_kit.reporting.results import record_incomplete

_ERRORS = (
    LDAPSessionError, KerberosError, OSError, SSL.Error, EOFError, PyAsn1Error,
    ValueError, UnicodeError, KeyError, TypeError, IndexError, NotImplementedError, struct.error,
    InvalidChecksum,
)


class Pre2kResults(TypedDict):
    accounts_found: int
    accounts: list[str]
    tgt_obtained: bool
    account_tgts: dict[str, str]
    tickets: dict[str, Credential]
    ticket_errors: dict[str, str]


def _redact(text: str, *secrets: str) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


def _evidence(name: str, details: list[str], *secrets: str) -> None:
    output = _redact("\n".join(details), *secrets)
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(name, [], output, "")])


def pre2k_cache_dir() -> Path:
    """Keep the existing cache location for compatibility with prior runs."""
    nxc_path = os.environ.get("NXC_PATH", str(Path.home() / ".nxc"))
    return Path(os.path.normpath(nxc_path)) / "modules" / "pre2k" / "ccache"


def _save_cache(cache: CCache, principal: str) -> Path:
    if not re.fullmatch(r"[a-z0-9_.-]+", principal):
        raise ValueError("Cannot safely determine the ticket cache filename.")
    directory = pre2k_cache_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = directory / f"{principal}.ccache"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=directory, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(cache.getData())
        os.replace(temporary, destination)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    return destination


def _matching_tgt(cache: CCache, account: str, domain: str) -> Credential:
    expected = f"{account.removesuffix('$')}@{domain}".casefold()
    client = cache.principal.prettyPrint().decode("utf-8").casefold()
    tgt_name = f"krbtgt/{domain}@{domain}".casefold()
    credential = cache.getCredential(tgt_name, anySPN=False)
    if credential is None:
        raise ValueError("The acquired ticket contains no matching TGT.")
    ticket_client = credential["client"].prettyPrint().decode("utf-8").casefold()
    ticket_server = credential["server"].prettyPrint().decode("utf-8").casefold()
    if (
        client.replace("$@", "@") != expected
        or ticket_client.replace("$@", "@") != expected
        or ticket_server != tgt_name
    ):
        raise ValueError("The acquired ticket does not match the account and domain.")
    return credential


def pre2k_check(
    dc_ip: str, username: str, password: str, domain: str
) -> tuple[Pre2kResults, list[Finding]]:
    """Find pre-created accounts and request a TGT once for each candidate."""
    rows, _ = authenticated_ldap_search(
        "pre2k-query", dc_ip, domain, username, password,
        "(&(objectClass=computer)(userAccountControl=4128))",
        ["sAMAccountName", "userAccountControl"],
    )
    accounts: list[str] = []
    seen: set[str] = set()
    for row in rows:
        try:
            values = ldap_attributes(row)
            names = values.get("samaccountname", [])
            flags = values.get("useraccountcontrol", [])
            if len(names) != 1 or len(flags) != 1 or flags[0] != b"4128":
                raise ValueError("LDAP returned an incomplete pre-created computer record.")
            account = names[0].decode("utf-8")
            if not account.endswith("$") or not account[:-1] or account.casefold() in seen:
                raise ValueError("LDAP returned an invalid or duplicate computer account.")
            seen.add(account.casefold())
            accounts.append(account)
        except (ValueError, UnicodeError, PyAsn1Error) as exc:
            record_incomplete("Pre2K account discovery", dc_ip, str(exc))

    results: Pre2kResults = {
        "accounts_found": len(accounts),
        "accounts": accounts,
        "tgt_obtained": False,
        "account_tgts": {},
        "tickets": {},
        "ticket_errors": {},
    }
    details = [
        f"Target DC: {dc_ip}",
        "Method: authenticated LDAP search and Kerberos TGT requests",
        f"Found {len(accounts)} pre-created computer account(s).",
    ]
    for account in accounts:
        principal = account[:-1].lower()
        machine_password = principal[:14]
        try:
            tgt, _cipher, old_key, session_key = getKerberosTGT(
                Principal(principal, type=constants.PrincipalNameType.NT_PRINCIPAL.value),
                machine_password, domain, "", "", kdcHost=dc_ip,
            )
        except KerberosError as exc:
            if exc.getErrorCode() == constants.ErrorCodes.KDC_ERR_PREAUTH_FAILED.value:
                results["account_tgts"][principal] = "Failed"
                details.append(f"{account}: TGT request rejected (pre-authentication failed).")
            else:
                results["account_tgts"][principal] = "Error"
                reason = _redact(f"TGT request failed: {exc}", password, machine_password)
                details.append(f"{account}: {reason}")
                record_incomplete("Pre2K TGT acquisition", account, reason)
            continue
        except (SessionKeyDecryptionError, InvalidChecksum):
            results["account_tgts"][principal] = "Error"
            reason = "The TGT response could not be decrypted or verified."
            details.append(f"{account}: {reason}")
            record_incomplete("Pre2K TGT acquisition", account, reason)
            continue
        except _ERRORS as exc:
            results["account_tgts"][principal] = "Error"
            reason = f"TGT request failed ({type(exc).__name__})."
            if isinstance(exc, OSError):
                reason = _redact(f"{reason} {exc}", password, machine_password)
            details.append(f"{account}: {reason}")
            record_incomplete("Pre2K TGT acquisition", account, reason)
            continue

        results["tgt_obtained"] = True
        results["account_tgts"][principal] = "Successful"
        details.append(f"{account}: TGT successfully obtained.")
        try:
            cache = CCache()
            cache.fromTGT(tgt, old_key, session_key)
            credential = _matching_tgt(cache, account, domain)
            results["tickets"][account.casefold()] = credential
            try:
                path = _save_cache(cache, principal)
            except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error,
                    PyAsn1Error) as exc:
                reason = _redact(
                    f"Could not save the acquired ticket cache: {type(exc).__name__}: {exc}",
                    password, machine_password,
                )
                details.append(f"{account}: {reason}")
                record_incomplete("Pre2K ticket cache", account, reason)
            else:
                details.append(f"{account}: Ticket cache saved to {path}.")
        except _ERRORS as exc:
            reason = f"Could not verify the acquired ticket ({type(exc).__name__})."
            details.append(f"{account}: {reason}")
            results["ticket_errors"][account.casefold()] = reason

    _evidence("pre2k", details, password)
    findings: list[Finding] = []
    if results["tgt_obtained"]:
        finding = load_finding("pre2k", "PRE2K-001")
        successful_count = sum(
            status == "Successful" for status in results["account_tgts"].values()
        )
        format_counted_commentary(
            finding, len(accounts), "account", "accounts", operator=username,
            successful_count=count_text(successful_count),
            successful_subject=count_form(successful_count, "account", "accounts"),
        )
        if len(accounts) == 1:
            finding.evidence.append(f"Pre-created computer account `{accounts[0]}` was identified.")
        elif len(accounts) > 1:
            finding.evidence.append("Multiple pre-created computer accounts were identified.")
        finding.evidence.append(
            "A Kerberos TGT was successfully obtained using the default machine account "
            "password convention."
        )
        finding.evidence_in_commentary = True
        finding.show_evidence_heading = False
        finding.evidence_introduction = (
            "The following steps were performed to validate that the pre-created computer "
            "account could authenticate using the default machine account password convention:"
        )
        findings.append(finding)
    return results, findings


def resolve_dc_hostname(dc_ip: str, domain: str) -> str:
    """Read the actual target DC's hostname from its RootDSE."""
    connection = None
    try:
        connection = LDAPConnection(f"ldap://{domain.rstrip('.')}", dstIp=dc_ip)
        rows = connection.search(
            searchBase="", scope=0, searchFilter="(objectClass=*)",
            attributes=["dnsHostName"], sizeLimit=0,
        )
        if len(rows) != 1 or not isinstance(rows[0], SearchResultEntry):
            raise ValueError("LDAP did not return the DC's RootDSE.")
        values = ldap_attributes(rows[0]).get("dnshostname", [])
        if len(values) != 1:
            raise ValueError("LDAP did not return a unique DC hostname.")
        return values[0].decode("utf-8").rstrip(".")
    except _ERRORS as exc:
        raise CheckExecutionError("pre2k-dc-hostname", [], stderr=str(exc)) from None
    finally:
        if connection is not None:
            connection.close()


def validate_pre2k_ldap(
    account: str, domain: str, dc_ip: str, credential: Credential, dc_hostname: str
) -> tuple[bool, str]:
    """Validate the current in-memory TGT with a signed, identity-verified bind."""
    principal = account.removesuffix("$").lower()
    details = [
        f"Target DC: {dc_hostname} ({dc_ip})",
        "Method: signed Kerberos LDAP using the newly acquired TGT",
        f"Account: {account}",
    ]
    connection = None
    reason = ""
    try:
        if not re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+", dc_hostname):
            raise ValueError("Invalid domain controller hostname.")
        ticket_user = credential["client"].prettyPrint().decode("utf-8").rsplit("@", 1)[0]
        connection = LDAPConnection(
            f"ldap://{dc_hostname}", baseDN=domain_base_dn(domain), dstIp=dc_ip
        )
        connection.kerberosLogin(
            ticket_user, "", domain=domain, kdcHost=dc_ip,
            TGT=credential.toTGT(), useCache=False,
        )
        identity = verify_ldap_identity(connection, account)
        details.append(f"Bind response: authenticated as {ascii(identity)}")
    except _ERRORS as exc:
        reason = f"Kerberos LDAP validation failed: {type(exc).__name__}: {exc}"
        details.append(reason)
    finally:
        if connection is not None:
            connection.close()
    evidence_principal = re.sub(r"[^a-z0-9_.-]", "_", principal)
    if evidence_principal != principal:
        digest = hashlib.sha256(principal.encode("utf-8")).hexdigest()[:12]
        evidence_principal += f"-{digest}"
    _evidence(f"pre2k-ldap-{evidence_principal}", details)
    return not reason, reason
