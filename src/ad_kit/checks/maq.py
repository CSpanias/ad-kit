"""
Machine Account Quota assessment checks.
"""

import io
import re
import secrets
import sys
from typing import Callable, TypeVar

from impacket import nt_errors
from impacket.ldap.ldap import LDAPConnection, LDAPSessionError
from impacket.ldap.ldapasn1 import AddRequest, AddResponse, DelRequest, DelResponse
from impacket.nmb import NetBIOSError, NetBIOSTimeout
from impacket.smbconnection import SessionError, SMBConnection
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.checks.ldap import (
    authenticated_ldap_search,
    domain_base_dn,
    escape_ldap_filter,
    ldap_attributes,
    verify_ldap_identity,
)
from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    get_evidence_dir,
    warn_test_artifact_remaining,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.util import require_session
from ad_kit.reporting.results import record_incomplete, record_observation

_LDAP_ERRORS = (LDAPSessionError, OSError, SSL.Error, EOFError, PyAsn1Error, ValueError)
_LDAPResponse = TypeVar("_LDAPResponse", AddResponse, DelResponse)


def _machine_evidence(
    name: str, details: list[str], *secrets_to_hide: str, capture: bool = True
) -> None:
    output = "\n".join(details)
    for secret in secrets_to_hide:
        if secret:
            output = output.replace(secret, "[REDACTED]")
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    if capture:
        append_captured_evidence([CheckEvidence(name, [], output, "")])


def _machine_connection(dc_ip: str, domain: str, username: str, password: str) -> LDAPConnection:
    connection = LDAPConnection(
        f"ldap://{domain.rstrip('.')}", baseDN=domain_base_dn(domain),
        dstIp=dc_ip, signing=True,
    )
    authenticated = False
    try:
        connection.login(user=username, password=password, domain=domain.rstrip("."))
        verify_ldap_identity(connection, username)
        authenticated = True
    finally:
        if not authenticated:
            connection.close()
    return connection


def _machine_response(
    connection: LDAPConnection, request: AddRequest | DelRequest,
    response_type: type[_LDAPResponse],
) -> _LDAPResponse:
    responses = connection.sendReceive(request)
    if len(responses) != 1:
        raise ValueError("LDAP returned an unexpected operation response.")
    response = responses[0]["protocolOp"].getComponent()
    if not isinstance(response, response_type):
        raise ValueError("LDAP returned an unexpected operation response.")
    return response


def delete_machine_account(
    name: str, dc_ip: str, domain: str, username: str, password: str, machine_name: str
) -> bool:
    dn = f"CN={machine_name},CN=Computers,{domain_base_dn(domain)}"
    details = [
        f"Target: {dc_ip}", "Method: authenticated NTLM/SASL LDAP delete",
        f"Account: {machine_name}$", f"Distinguished name: {dn}",
    ]
    connection = None
    try:
        connection = _machine_connection(dc_ip, domain, username, password)
        response = _machine_response(connection, DelRequest(dn), DelResponse)
        code = int(response["resultCode"])
        details.append(f"LDAP result: {response['resultCode'].prettyPrint()}")
        if code:
            details.append(f"Diagnostic: {response['diagnosticMessage']}")
        return code == 0
    except _LDAP_ERRORS as exc:
        message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        details.append(f"Error: {type(exc).__name__}: {message}")
        raise CheckExecutionError(name, [], stderr=message) from None
    finally:
        if connection is not None:
            connection.close()
        _machine_evidence(name, details, password)


def _authenticate_machine(dc_ip: str, domain: str, machine_name: str, password: str) -> bool:
    details = [
        f"Target: {dc_ip}", "Method: SMB authentication",
        f"Account: {machine_name}$",
    ]
    connection = None
    try:
        connection = SMBConnection(dc_ip, dc_ip)
        connection.login(f"{machine_name}$", password, domain.rstrip("."))
        if connection.isGuestSession():
            raise ValueError("SMB returned a guest session instead of machine authentication.")
        details.append("Result: authenticated")
        return True
    except (SessionError, OSError, NetBIOSError, NetBIOSTimeout, ValueError) as exc:
        message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        details.append(f"Error: {type(exc).__name__}: {message}")
        record_incomplete("MAQ machine authentication", dc_ip, message)
        return False
    finally:
        if connection is not None:
            connection.close()
        _machine_evidence("maq-auth-machine", details, password)


def _read_maq(dc_ip: str, domain: str, username: str, password: str) -> tuple[str, str]:
    base = domain_base_dn(domain)
    ou = f"OU=Domain Controllers,{base}"
    query = "(|" + "".join(
        f"(distinguishedName={escape_ldap_filter(dn)})" for dn in (base, ou)
    ) + ")"
    entries, _ = authenticated_ldap_search(
        "maq", dc_ip, domain, username, password, query,
        ["ms-DS-MachineAccountQuota", "gPLink", "gPOptions"],
    )
    objects = {}
    for entry in entries:
        dn = str(entry["objectName"]).casefold()
        if dn not in {base.casefold(), ou.casefold()} or dn in objects:
            raise CheckExecutionError("maq", [], stderr="Unexpected or duplicate policy scope.")
        objects[dn] = ldap_attributes(entry)
    root = objects.get(base.casefold())
    if root is None:
        raise CheckExecutionError("maq", [], stderr="LDAP did not return the domain object.")
    quotas = root.get("ms-ds-machineaccountquota", [])
    if len(quotas) != 1:
        raise CheckExecutionError("maq", [], stderr="LDAP did not return a unique machine quota.")
    try:
        quota = quotas[0].decode("ascii").strip()
        if not quota.isdecimal() or int(quota) > 0xFFFFFFFF:
            raise ValueError("Invalid machine quota.")
    except ValueError as exc:
        raise CheckExecutionError("maq", [], stderr=str(exc)) from None

    record_observation(f"machine account quota: {quota}")

    try:
        authenticated_ldap_search(
            "maq-computer-containers", dc_ip, domain, username, password,
            "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=domainDNS))",
            ["distinguishedName", "allowedChildClassesEffective"],
        )
    except CheckExecutionError as exc:
        record_incomplete("MAQ computer containers", dc_ip, str(exc))

    controller_scope = objects.get(ou.casefold())
    if controller_scope is None:
        record_incomplete(
            "MAQ linked policy", ou,
            f"Machine account quota: {quota}; LDAP did not return the DC policy scope.",
        )
        return quota, "Unknown"
    try:
        links = []
        block_values = controller_scope.get("gpoptions", [])
        if len(block_values) > 1:
            raise ValueError("Multiple DC policy inheritance flags were returned.")
        block = int(block_values[0]) if block_values else 0
        if block not in (0, 1):
            raise ValueError("Invalid DC policy inheritance flags.")
        pattern = re.compile(r"\[LDAP://cn=\{([0-9a-f-]{36})\}[^;\]]*;(\d+)\]", re.I)
        for attrs, is_domain in ((controller_scope, False), (root, True)):
            values = attrs.get("gplink", [])
            if len(values) > 1:
                raise ValueError("Multiple group policy link attributes were returned.")
            if not values:
                continue
            text = values[0].decode("utf-8")
            matches = list(pattern.finditer(text))
            if pattern.sub("", text).strip():
                raise ValueError("Could not parse group policy links.")
            for match in matches:
                flags = int(match.group(2))
                if flags & ~3:
                    raise ValueError("Invalid group policy link flags.")
                if flags & 1 or (is_domain and block and not flags & 2):
                    continue
                links.append(match.group(1).upper())
    except (ValueError, UnicodeError) as exc:
        record_incomplete(
            "MAQ linked policy", dc_ip,
            f"Machine account quota: {quota}; could not inspect linked policies: {exc}",
        )
        return quota, "Unknown"

    details = [f"Target: {dc_ip}", "Method: authenticated SMB read of linked policy templates"]
    group = "Unknown"
    if links:
        connection = None
        try:
            connection = SMBConnection(dc_ip, dc_ip)
            connection.login(username, password, domain.rstrip("."))
            missing = {
                nt_errors.STATUS_NO_SUCH_FILE, nt_errors.STATUS_OBJECT_NAME_NOT_FOUND,
                nt_errors.STATUS_OBJECT_PATH_NOT_FOUND,
            }
            for guid in dict.fromkeys(links):
                path = (
                    f"{domain.rstrip('.')}\\Policies\\{{{guid}}}\\MACHINE\\Microsoft\\"
                    "Windows NT\\SecEdit\\GptTmpl.inf"
                )
                buffer = io.BytesIO()
                try:
                    connection.getFile("SYSVOL", path, buffer.write)
                    text = buffer.getvalue().decode("utf-16le")
                except (SessionError, OSError, NetBIOSError, NetBIOSTimeout, UnicodeError) as exc:
                    if isinstance(exc, SessionError) and exc.getErrorCode() in missing:
                        details.append(f"Policy {guid}: security template not present")
                        continue
                    message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
                    details.append(f"Policy {guid}: {type(exc).__name__}: {message}")
                    record_incomplete(
                        "MAQ linked policy", f"{dc_ip} (policy {guid})",
                        f"Machine account quota: {quota}; policy template unreadable: {message}",
                    )
                    continue
                for line in text.splitlines():
                    privilege_match = re.match(
                        r"^\s*SeMachineAccountPrivilege\s*=(.*)$", line.lstrip("\ufeff")
                    )
                    if privilege_match:
                        principals = [part.strip().lstrip("*").casefold()
                                      for part in privilege_match.group(1).split(",")]
                        if "s-1-5-11" in principals or "authenticated users" in principals:
                            group = "Authenticated Users"
                        details.append(f"Policy {guid}: {ascii(line.strip())}")
                        break
        except (SessionError, OSError, NetBIOSError, NetBIOSTimeout, UnicodeError) as exc:
            message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
            details.append(f"Error: {type(exc).__name__}: {message}")
            record_incomplete(
                "MAQ linked policy", dc_ip,
                f"Machine account quota: {quota}; policy templates unreadable: {message}",
            )
        finally:
            if connection is not None:
                connection.close()
    details.append(f"Result: {group}")
    output = "\n".join(details)
    if password:
        output = output.replace(password, "[REDACTED]")
    (get_evidence_dir() / "maq-policy.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence("maq-policy", [], output, "")])
    return quota, group


def maq_check(
    dc_ip: str,
    username: str,
    password: str,
    on_step: Callable[[int], None] | None = None,
) -> dict:
    """
    Retrieve and assess the domain Machine Account
    Quota configuration.

    The check authenticates to Active Directory using
    the supplied credentials and retrieves Machine
    Account Quota settings together with delegated
    permissions that allow users to join devices to
    the domain.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            Domain username.

        password:
            Domain password.

        on_step:
            Optional callback invoked before each attempted probe step.

    Returns:
        Dictionary containing Machine Account Quota configuration and 
        machine-account creation test results.
    """

    if on_step is not None:
        on_step(1)
    domain = require_session()["domain"]
    quota, join_group = _read_maq(dc_ip, domain, username, password)

    machine_name = f"ADKIT-{secrets.token_hex(4).upper()}"
    machine_password = secrets.token_hex(8)

    results = {
        "machine_account_quota": quota,
        "machine_join_group": join_group,

        "machine_name": machine_name,
        "machine_password": machine_password,

        "machine_created": False,
        "machine_authenticated": False,
        "machine_deleted": False,

        "cleanup_method": "None",
    }

    if int(quota) > 0:
        if on_step is not None:
            on_step(2)
        dn = f"CN={machine_name},CN=Computers,{domain_base_dn(domain)}"
        request = AddRequest()
        request["entry"] = dn
        attributes = {
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "sAMAccountName": [f"{machine_name}$"],
            "unicodePwd": [f'"{machine_password}"'.encode("utf-16le")],
            "userAccountControl": ["4096"],
            "dNSHostName": [f"{machine_name}.{domain.rstrip('.')}"],
            "servicePrincipalName": [
                f"HOST/{machine_name}", f"HOST/{machine_name}.{domain.rstrip('.')}",
                f"RestrictedKrbHost/{machine_name}",
                f"RestrictedKrbHost/{machine_name}.{domain.rstrip('.')}",
            ],
        }
        for index, (key, values) in enumerate(attributes.items()):
            request["attributes"][index]["type"] = key
            request["attributes"][index]["vals"].setComponents(*values)

        details = [
            f"Target: {dc_ip}", "Method: authenticated NTLM/SASL LDAP add",
            f"Account: {machine_name}$", f"Distinguished name: {dn}",
            "Password: [REDACTED]",
        ]
        connection = None
        awaiting_response = False
        try:
            _machine_evidence(
                "maq-create-machine", details, password, machine_password, capture=False
            )
            connection = _machine_connection(dc_ip, domain, username, password)
            awaiting_response = True
            response = _machine_response(connection, request, AddResponse)
            code = int(response["resultCode"])
            results["machine_created"] = code == 0
            awaiting_response = False
            details.append(f"LDAP result: {response['resultCode'].prettyPrint()}")
            if code:
                details.append(f"Diagnostic: {response['diagnosticMessage']}")
                if code != 50:
                    raise ValueError(
                        f"LDAP machine creation failed: {response['resultCode'].prettyPrint()}: "
                        f"{response['diagnosticMessage']}"
                    )
            _machine_evidence("maq-create-machine", details, password, machine_password)
            if results["machine_created"]:
                if on_step is not None:
                    on_step(3)
                results["machine_authenticated"] = _authenticate_machine(
                    dc_ip, domain, machine_name, machine_password
                )
        except _LDAP_ERRORS as exc:
            message = str(exc)
            for secret in (password, machine_password):
                if secret:
                    message = message.replace(secret, "[REDACTED]")
            details.append(f"Error: {type(exc).__name__}: {message}")
            _machine_evidence("maq-create-machine", details, password, machine_password)
            raise CheckExecutionError("maq-create-machine", [], stderr=message) from None
        finally:
            try:
                if connection is not None:
                    connection.close()
            finally:
                if awaiting_response:
                    warn_test_artifact_remaining(
                        "machine account", f"{machine_name}$", "maq-create-machine"
                    )
                if results["machine_created"]:
                    interrupted = sys.exc_info()[0] is not None
                    try:
                        if on_step is not None:
                            on_step(4)
                    finally:
                        try:
                            results["machine_deleted"] = delete_machine_account(
                                "maq-delete-machine", dc_ip, domain, username, password,
                                machine_name,
                            )
                        except CheckExecutionError as exc:
                            record_incomplete("MAQ machine cleanup", dc_ip, str(exc), notify=False)
                        finally:
                            if not results["machine_deleted"]:
                                results["cleanup_method"] = "Domain Admin Required"
                                if interrupted or sys.exc_info()[0] is not None:
                                    warn_test_artifact_remaining(
                                        "machine account", f"{machine_name}$", "maq-create-machine"
                                    )
                    if results["machine_deleted"]:
                        results["cleanup_method"] = "Standard User"

    return results