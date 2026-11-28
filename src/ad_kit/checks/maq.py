"""
Machine Account Quota assessment checks.
"""

import io
import re
import secrets

from impacket import nt_errors
from impacket.nmb import NetBIOSError, NetBIOSTimeout
from impacket.smbconnection import SessionError, SMBConnection

from ad_kit.checks.ldap import (
    authenticated_ldap_search,
    domain_base_dn,
    escape_ldap_filter,
    ldap_attributes,
)
from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    get_evidence_dir,
    run_check,
    warn_test_artifact_remaining,
)
from ad_kit.core.exceptions import ADKitError, CheckExecutionError
from ad_kit.core.util import require_session
from ad_kit.reporting.results import record_incomplete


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
        record_incomplete("MAQ delegated group", ou, "LDAP did not return the DC policy scope.")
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
        record_incomplete("MAQ delegated group", dc_ip, str(exc))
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
                except SessionError as exc:
                    if exc.getErrorCode() in missing:
                        details.append(f"Policy {guid}: security template not present")
                        continue
                    raise
                text = buffer.getvalue().decode("utf-16le")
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
            record_incomplete("MAQ delegated group", dc_ip, message)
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

    Returns:
        Dictionary containing Machine Account Quota configuration and 
        machine-account creation test results.
    """

    quota, join_group = _read_maq(dc_ip, require_session()["domain"], username, password)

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

        create_output = run_check(
            "maq-create-machine",
            [
                "nxc", "ldap", dc_ip,
                "-u", username,
                "-p", password,
                "-M", "add-computer",
                "-o",
                f"NAME={machine_name}",
                f"PASSWORD={machine_password}",
            ],
        )

        if "successfully added" in create_output.lower():

            results["machine_created"] = True

            # Machine validation
            try:
                auth_output = run_check(
                    "maq-auth-machine",
                    [
                        "nxc", "smb", dc_ip,
                        "-u", f"{machine_name}$",
                        "-p", machine_password,
                    ],
                )

                if "[+]" in auth_output:
                    results["machine_authenticated"] = True

                delete_output = run_check(
                    "maq-delete-machine",
                    [
                        "nxc", "ldap", dc_ip,
                        "-u", username,
                        "-p", password,
                        "-M", "add-computer",
                        "-o",
                        f"NAME={machine_name}",
                        f"PASSWORD={machine_password}",
                        "DELETE=True",
                    ],
                )
            except (ADKitError, KeyboardInterrupt):
                warn_test_artifact_remaining(
                    "machine account", f"{machine_name}$", "maq-create-machine"
                )
                raise

            if "successfully deleted" in delete_output.lower():

                results["machine_deleted"] = True
                results["cleanup_method"] = "Standard User"

            else:
                warn_test_artifact_remaining(
                    "machine account", f"{machine_name}$", "maq-create-machine"
                )
                results["cleanup_method"] = "Domain Admin Required"

    return results