"""
Initial engagement enumeration functionality.
"""

import ipaddress
import re
import tempfile
from pathlib import Path

import typer
from impacket.ldap.ldap import LDAPConnection
from impacket.ldap.ldapasn1 import SearchResultEntry
from rich.table import Table

from ad_kit.checks.ldap import (
    authenticated_ldap_search,
    domain_base_dn,
    domain_sid,
    escape_ldap_filter,
    ldap_attributes,
    validate_ldap_credentials,
)
from ad_kit.checks.smb import _resolve_host
from ad_kit.commands.rusthound import run_rusthound
from ad_kit.core.checks import run_logged_command
from ad_kit.core.console import (
    console,
    print_error,
    print_info,
    print_section,
    print_success,
    print_warning,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.preflight import confirm_enum_impact, enum_preflight
from ad_kit.core.util import generate_scp_command, get_artefacts_dir, progress, save_session


def _artefact_snapshot(output_dir: Path, pattern: str) -> dict[Path, tuple[int, int, int]]:
    """Track file metadata to identify outputs created or replaced by a command."""
    snapshot = {}
    for path in output_dir.glob(pattern):
        if path.is_file():
            stat = path.stat()
            snapshot[path] = (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)
    return snapshot


def _new_artefacts(
    output_dir: Path, pattern: str, before: dict[Path, tuple[int, int, int]]
) -> list[Path]:
    after = _artefact_snapshot(output_dir, pattern)
    return sorted(path for path, state in after.items() if before.get(path) != state)


def _dump_ntds(
    domain: str,
    username: str,
    password: str,
    dc_ips: list[str],
    output_dir: Path,
) -> tuple[Path, str] | None:
    """Try each DC with an isolated secretsdump output directory."""
    record = re.compile(
        r"[^:\r\n]+:\d+:[0-9a-f]{32}:[0-9a-f]{32}:::"
        r"(?:\s+\(status=(?:Enabled|Disabled|N/A)\))?",
        re.IGNORECASE,
    )
    auth_errors = (
        "STATUS_LOGON_FAILURE", "STATUS_WRONG_PASSWORD", "STATUS_ACCOUNT_LOCKED_OUT",
        "STATUS_ACCOUNT_DISABLED", "STATUS_ACCOUNT_RESTRICTION", "STATUS_PASSWORD_EXPIRED",
        "STATUS_PASSWORD_MUST_CHANGE", "STATUS_NO_SUCH_USER", "KDC_ERR_PREAUTH_FAILED",
        "KDC_ERR_CLIENT_REVOKED", "KDC_ERR_C_PRINCIPAL_UNKNOWN", "LOGON FAILURE",
        "ACCOUNT LOCKED",
    )

    for dc_ip in dict.fromkeys(dc_ips):
        print_info(f"Attempting NTDS dump from {dc_ip}.")
        with tempfile.TemporaryDirectory(dir=output_dir.resolve(), prefix=".ntds-") as directory:
            attempt_dir = Path(directory)
            try:
                with progress("[cyan]Running secretsdump..."):
                    result = run_logged_command(
                        f"enum-ntds-{dc_ip}",
                        [
                            "secretsdump.py",
                            f"{domain}/{username}:{password}@{dc_ip}",
                            "-debug",
                            "-user-status",
                            "-just-dc-ntlm",
                            "-outputfile",
                            domain,
                        ],
                        cwd=attempt_dir,
                        sensitive_values=[password],
                        evidence_directory=output_dir / "evidence",
                    )
            except OSError as exc:
                print_error(f"Unable to start secretsdump: {exc}")
                return None

            output = result.stdout + "\n" + result.stderr
            diagnostics = [
                line.strip() for line in output.splitlines()
                if re.match(r"^\s*(?:\[-\]|\[!\]|ERROR:|CRITICAL:)", line, re.IGNORECASE)
            ]
            for line in output.splitlines():
                match = re.match(
                    r"^\s*\[\+\]\s+Exiting NTDSHashes\.dump\(\) because\s+(.+)$",
                    line, re.IGNORECASE,
                )
                if match:
                    diagnostics.append(f"Preliminary NTDS check failed: {match.group(1)}")
            if not diagnostics and result.returncode and result.stderr.strip():
                diagnostics = [result.stderr.strip().splitlines()[-1]]
            attempt_file = attempt_dir / f"{domain}.ntds"
            valid_records = False
            if attempt_file.is_file():
                try:
                    with attempt_file.open(encoding="utf-8") as dump:
                        for line in dump:
                            line = line.strip()
                            if not line:
                                continue
                            if not record.fullmatch(line):
                                valid_records = False
                                break
                            valid_records = True
                except (OSError, UnicodeError) as exc:
                    print_warning(f"Unable to read NTDS dump from {dc_ip}: {exc}")
                    valid_records = False

            incomplete = any(attempt_dir.glob("sessionresume_*"))
            if result.returncode == 0 and not diagnostics and not incomplete and valid_records:
                destination = output_dir / attempt_file.name
                attempt_file.replace(destination)
                return destination, dc_ip

            print_warning(f"NTDS dump from {dc_ip} did not complete.")
            if diagnostics:
                for line in diagnostics:
                    if password:
                        line = line.replace(password, "[REDACTED]")
                    line = re.sub(r"\b[0-9a-f]{32}\b", "[REDACTED]", line, flags=re.IGNORECASE)
                    print_warning(line)
            elif result.returncode:
                print_warning(f"secretsdump exited with code {result.returncode}.")
            elif incomplete:
                print_warning("secretsdump left an incomplete resume file.")
            else:
                print_warning("No valid NTDS hash records were produced.")

            if any(error in output.upper() for error in auth_errors):
                print_error("Authentication failure detected; not trying additional DCs.")
                return None

    return None


# TODO: Automate domain and DC resolution
def identify_domain_controller(
    dc_ip: str,
) -> tuple[str, str]:
    """
    Identify a Domain Controller and its domain
    from an IP address.

    Args:
        dc_ip: Domain Controller IP address.

    Returns:
        A tuple containing:
        - Fully qualified Domain Controller hostname.
        - Active Directory domain name.

    Raises:
        RuntimeError: If the Domain Controller
            hostname or domain cannot be identified.
    """

    connection = LDAPConnection(f"ldap://{dc_ip}", dstIp=dc_ip)
    try:
        rows = connection.search(
            searchBase="", scope=0, searchFilter="(objectClass=*)",
            attributes=["dnsHostName", "defaultNamingContext"], sizeLimit=0,
        )
    finally:
        connection.close()
    if len(rows) != 1 or not isinstance(rows[0], SearchResultEntry):
        raise RuntimeError("LDAP RootDSE did not identify the Domain Controller.")
    attributes = ldap_attributes(rows[0])
    hostnames = attributes.get("dnshostname", [])
    naming_contexts = attributes.get("defaultnamingcontext", [])
    if len(hostnames) != 1 or len(naming_contexts) != 1:
        raise RuntimeError("LDAP RootDSE did not return a unique hostname and domain.")
    fqdn = hostnames[0].decode("utf-8").rstrip(".")
    naming_context = naming_contexts[0].decode("utf-8")
    labels = naming_context.split(",")
    if not all(re.fullmatch(r"DC=[A-Za-z0-9_-]+", label, re.IGNORECASE) for label in labels):
        raise RuntimeError("LDAP RootDSE returned an invalid domain naming context.")
    domain = ".".join(label[3:] for label in labels)
    domain_base_dn(domain)
    if not fqdn.casefold().endswith("." + domain.casefold()) or "." not in fqdn:
        raise RuntimeError("LDAP RootDSE returned a hostname outside the discovered domain.")
    return fqdn.split(".", 1)[0].upper(), domain.upper()


def write_results(
    domain: str,
    dc_hostnames: list[str],
    dc_ips: list[str],
) -> None:
    """
    Write discovery results to files.

    Args:
        domain: Domain name.
        dc_hostnames: DC hostnames.
        dc_ips: DC IP addresses.
    """

    artefacts_dir = get_artefacts_dir()

    (artefacts_dir / "domain.txt").write_text(
        f"{domain}\n".upper(), 
        encoding="utf-8"
    )

    dc_hostnames = sorted(dc_hostnames)

    (artefacts_dir / "dc-hostnames.txt").write_text(
        "\n".join(dc_hostnames).upper() + "\n",
        encoding="utf-8",
    )

    dc_ips = sorted(dc_ips)

    (artefacts_dir / "dc-ips.txt").write_text(
        "\n".join(dc_ips) + "\n",
        encoding="utf-8",
    )


class AccountLockedError(RuntimeError):
    """Prevent additional validation attempts against a locked account."""


def validate_credentials(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> tuple[bool, bool]:
    """
    Validate credentials and the privileged group memberships used by NetExec.

    Returns:
        (
            authentication_successful,
            privileged_access,
        )
    """
    status = validate_ldap_credentials(dc_ip, domain, username, password)
    if status == "invalid":
        return False, False
    if status == "locked":
        raise AccountLockedError("LDAP credential validation reported that the account is locked.")
    if status != "valid":
        raise RuntimeError(f"LDAP credential validation returned {status}.")

    sid = domain_sid("enum-domain-sid", dc_ip, domain, username, password)
    group_sids = [f"{sid}-{rid}" for rid in (512, 519, 544)]
    group_sids += [f"S-1-5-32-{rid}" for rid in (544, 549, 551)]
    group_filter = "(|" + "".join(f"(objectSid={value})" for value in group_sids) + ")"
    groups, _ = authenticated_ldap_search(
        "enum-privileged-groups", dc_ip, domain, username, password,
        group_filter, ["distinguishedName"], binary_sid_filter=True,
    )
    if not groups:
        raise RuntimeError("LDAP did not return any privileged groups for validation.")
    group_filters = []
    for group in groups:
        dn = str(group["objectName"])
        if not dn:
            raise RuntimeError("LDAP returned a privileged group without a distinguished name.")
        group_filters.append(f"(memberOf:1.2.840.113556.1.4.1941:={escape_ldap_filter(dn)})")
    group_filters.extend(f"(primaryGroupID={rid})" for rid in (512, 519, 544, 549, 551))
    account = username.rsplit("\\", 1)[-1].split("@", 1)[0]
    search_filter = (
        f"(&(objectCategory=user)(sAMAccountName={escape_ldap_filter(account)})"
        f"(|{''.join(group_filters)}))"
    )
    entries, _ = authenticated_ldap_search(
        "enum-account-privileges", dc_ip, domain, username, password,
        search_filter, ["sAMAccountName"],
    )
    if len(entries) > 1:
        raise RuntimeError("LDAP returned multiple accounts during privilege validation.")
    return True, bool(entries)


def prompt_alternate_dc(dc_ip: str, domain: str) -> tuple[str, str] | None:
    print_warning(
        "Another authentication attempt may increase the account lockout risk."
    )
    if not typer.confirm("Try authentication on another Domain Controller?", default=False):
        console.print()
        return None
    console.print()
    alternate = typer.prompt("Alternate Domain Controller IP Address").strip()
    try:
        address = str(ipaddress.ip_address(alternate))
        current_address = ipaddress.ip_address(dc_ip)
    except ValueError as exc:
        raise ValueError("Invalid Domain Controller IP address.") from exc
    if ipaddress.ip_address(address) == current_address:
        raise ValueError("The alternate Domain Controller must be different.")
    hostname, alternate_domain = identify_domain_controller(address)
    if alternate_domain.casefold() != domain.casefold():
        raise RuntimeError("The alternate Domain Controller belongs to a different domain.")
    print_info(f"Using alternate Domain Controller: {hostname}.{alternate_domain} ({address}).")
    return address, f"{hostname}.{alternate_domain}"


def lookup_standard_user_status(
    dc_ip: str,
    domain: str,
    username: str,
    bind_username: str,
    bind_password: str,
) -> str:
    """Look up a user's directory presence and enabled state using another account."""
    account = username.rsplit("\\", 1)[-1].split("@", 1)[0].strip()
    if not account:
        raise ValueError("The standard username is empty.")
    search_filter = (
        f"(&(objectCategory=user)(sAMAccountName={escape_ldap_filter(account)}))"
    )
    entries, _ = authenticated_ldap_search(
        "enum-standard-user-lookup",
        dc_ip,
        domain,
        bind_username,
        bind_password,
        search_filter,
        ["sAMAccountName", "userAccountControl"],
    )
    if not entries:
        return "not_found"
    if len(entries) != 1:
        raise RuntimeError("LDAP returned multiple accounts for the standard username.")

    attributes = ldap_attributes(entries[0])
    names = attributes.get("samaccountname", [])
    controls = attributes.get("useraccountcontrol", [])
    if len(names) != 1 or len(controls) != 1:
        raise ValueError("LDAP did not return a unique account name and status.")
    returned_name = names[0].decode("utf-8").strip()
    control = controls[0].decode("ascii").strip()
    if returned_name.casefold() != account.casefold() or not control.isdecimal():
        raise ValueError("LDAP returned an invalid account name or status.")
    flags = int(control)
    if flags > 0xFFFFFFFF:
        raise ValueError("LDAP returned an invalid account status.")
    return "found_disabled" if flags & 2 else "found_enabled"


def export_domain_users(
    dc_ip: str,
    username: str,
    password: str,
    excluded_users: set[str],
    domain: str,
) -> tuple[int, int]:
    """
    Export and filter domain user accounts.

    Domain users are exported from Active Directory and written to
    'domain-users.txt'. Testing
    accounts specified in 'excluded_users' are removed
    from the exported dataset and the resulting list is
    written to 'domain-users-filtered.txt'.

    Args:
        dc_ip: Domain Controller IP address.
        username: LDAP username.
        password: LDAP password.
        excluded_users: User accounts to exclude from
            the filtered dataset.

    Returns:
        A tuple containing:
        - Total exported users.
        - Total users after filtering.

    Raises:
        RuntimeError: If the user export fails.
    """

    artefacts_dir = get_artefacts_dir()
    with tempfile.TemporaryDirectory(dir=artefacts_dir, prefix=".users-") as directory:
        entries, _ = authenticated_ldap_search(
            "enum-domain-users", dc_ip, domain, username, password,
            "(sAMAccountType=805306368)", ["sAMAccountName"],
        )
        if not entries:
            raise RuntimeError("LDAP returned no domain users; the export cannot be verified.")
        users = []
        seen = set()
        for entry in entries:
            attributes = ldap_attributes(entry)
            names = attributes.get("samaccountname", [])
            if len(names) != 1:
                raise RuntimeError("LDAP returned a user without a unique account name.")
            name = names[0].decode("utf-8").strip()
            if not name or "\n" in name or "\r" in name or name.casefold() in seen:
                raise RuntimeError("LDAP returned an invalid or duplicate user account name.")
            seen.add(name.casefold())
            users.append(name)
        staged_users = Path(directory) / "domain-users.txt"
        staged_filtered = Path(directory) / "domain-users-filtered.txt"
        staged_users.write_text("\n".join(users) + ("\n" if users else ""), encoding="utf-8")
        user_count = len(users)
        excluded = {user.casefold() for user in excluded_users}
        filtered_users = [user for user in users if user.casefold() not in excluded]
        staged_filtered.write_text(
            "\n".join(filtered_users) + ("\n" if filtered_users else ""), encoding="utf-8"
        )
        staged_users.replace(artefacts_dir / "domain-users.txt")
        staged_filtered.replace(artefacts_dir / "domain-users-filtered.txt")

    return user_count, len(filtered_users)


def enumerate_domain_controllers(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> list[tuple[str, str]]:
    """
    Enumerate all Domain Controllers in the domain.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            LDAP username.

        password:
            LDAP password.

    Returns:
        List of Domain Controllers as (hostname, ip_address) tuples.

    Raises:
        RuntimeError:
            If Domain Controllers cannot be identified.
    """
    entries, _ = authenticated_ldap_search(
        "enum-domain-controllers", dc_ip, domain, username, password,
        "(userAccountControl:1.2.840.113556.1.4.803:=8192)", ["dNSHostName"],
    )
    dcs = set()
    for entry in entries:
        hostnames = ldap_attributes(entry).get("dnshostname", [])
        if len(hostnames) != 1 or not hostnames[0]:
            raise RuntimeError("LDAP returned a Domain Controller without a unique DNS hostname.")
        hostname = hostnames[0].decode("utf-8").rstrip(".").upper()
        address = _resolve_host(hostname, dc_ip, domain)
        dcs.add((hostname, address))
    dcs = sorted(dcs)
    if not dcs:
        raise RuntimeError("No Domain Controllers were identified.")

    return dcs


def export_domain_computers(
    domain: str,
    dc_ip: str,
    username: str,
    password: str,
) -> tuple[int, int]:
    """
    Export domain computer accounts.

    Args:
        domain: Active Directory domain name.
        dc_ip: Domain Controller IP address.
        username: LDAP username.
        password: LDAP password.

    Returns:
        Number of exported hostnames and number of accounts without a usable hostname.

    Raises:
        RuntimeError: If the export fails.
    """

    entries, _ = authenticated_ldap_search(
        "enum-domain-computers", dc_ip, domain, username, password,
        "(sAMAccountType=805306369)", ["sAMAccountName", "dNSHostName"],
    )
    computers = []
    skipped = 0
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    for entry in entries:
        attributes = ldap_attributes(entry)
        names = attributes.get("samaccountname", [])
        if len(names) != 1:
            raise RuntimeError("LDAP returned a computer without a unique account name.")
        name = names[0].decode("utf-8").strip()
        if not name or "\n" in name or "\r" in name:
            raise RuntimeError("LDAP returned an invalid computer account name.")
        dns_names = attributes.get("dnshostname", [])
        if len(dns_names) > 1:
            raise RuntimeError("LDAP returned a computer with multiple DNS hostnames.")
        hostname = dns_names[0].decode("utf-8").rstrip(".") if dns_names else ""
        if hostname and len(hostname) <= 253 and re.fullmatch(
            rf"{label}(?:\.{label})+", hostname
        ):
            computers.append(hostname.upper())
        elif not hostname and re.fullmatch(rf"{label}\$", name):
            computers.append(f"{name[:-1].upper()}.{domain.upper()}")
        else:
            skipped += 1

    computers = sorted(set(computers))

    artefacts_dir = get_artefacts_dir()
    with tempfile.TemporaryDirectory(dir=artefacts_dir, prefix=".computers-") as directory:
        staged_computers = Path(directory) / "domain-computers.txt"
        staged_computers.write_text(
            "\n".join(computers) + ("\n" if computers else ""),
            encoding="utf-8",
        )
        staged_computers.replace(artefacts_dir / "domain-computers.txt")

    return len(computers), skipped


def print_summary(
    session_data: dict,
) -> None:
    """
    Print an enumeration summary.
    """

    print_section("Summary")

    table = Table(show_header=False)

    table.add_column("Item", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Domain", session_data["domain"])
    table.add_row("Domain Controllers", str(session_data["dc_count"]))
    table.add_row(
            "Standard User Authenticated (LDAP)",
            "Yes" if session_data["standard_user_validated"] else "No"
    )
    table.add_row(
        "Privileged Account (LDAP)",
        "Yes" if session_data["da_validated"] else "No"
    )
    lookup_status = session_data.get("standard_user_directory_status", "not_checked")
    lookup_label = {
        "not_checked": "Not checked",
        "found_enabled": "Found (enabled)",
        "found_disabled": "Found (disabled)",
        "not_found": "Not found",
        "unknown": "Unknown",
    }.get(lookup_status, "Unknown")
    table.add_row("Standard User Directory Lookup (LDAP)", lookup_label)
    table.add_row(
        "Domain Users", 
        str(session_data["domain_users_filtered_count"])
    )
    table.add_row(
        "Computer Accounts",
        str(session_data["domain_computers_count"])
        + (" (incomplete)" if session_data.get("domain_computers_skipped") else "")
    )
    table.add_row(
        "RustHound", 
        ("Completed" if session_data["rusthound_collected"] else "Skipped")
    )

    table.add_row(
        "NTDS Dump",
        (
            "Completed" if session_data["ntds_dumped"]
            else "Failed" if session_data.get("ntds_attempted")
            else "Skipped"
        ),
    )

    console.print(table)

#-------------------------------------------------------------------------------
# Main function
#-------------------------------------------------------------------------------
def run_enumeration() -> bool:
    """
    Bootstrap an Active Directory assessment.

    This includes domain discovery, Domain Controller enumeration, credential 
    validation, domain data collection, and BloodHound collection.
    """

    #---------------------------------------------------------------------------
    # DOMAIN ENUMERATION
    #---------------------------------------------------------------------------
    
    try:
        completed = True

        #-----------------------------------------------------------------------
        # ASSESSMENT CONFIGURATION
        #-----------------------------------------------------------------------
        
        print_section("Assessment Configuration")

        dc_ip = typer.prompt("Domain Controller IP Address")
        console.print()

        # Initialise variables
        std_user = ""
        std_pass = ""

        da_user = ""
        da_pass = ""

        std_validated = False
        da_validated = False

        # Validate Standard User
        validate_std = typer.confirm(
            "Validate Standard User account?",
            default=True,
        )
        console.print()

        if validate_std:

            std_user = typer.prompt("Standard User Username")
            std_pass = typer.prompt("Enter the Standard User password", hide_input=True)
            console.print()

        # Validate Domain Admin
        validate_da = typer.confirm(
            "Validate Domain Admin account?",
            default=True,
        )
        console.print()

        if validate_da:
    
            da_user = typer.prompt("Domain Admin Username")
            da_pass = typer.prompt("Domain Admin Password", hide_input=True)
            console.print()

        collect = typer.confirm("Run RustHound collection?", default=True)
        console.print()

        dump_ntds = False

        if validate_da:

            dump_ntds = typer.confirm("Dump NTDS hashes?", default=True)
            console.print()

        generate_scp_retrieval = typer.confirm(
            "Generate SCP retrieval command?",
            default=False,
        )

        enum_preflight(
            collect=collect, dump_ntds=dump_ntds, retrieval=generate_scp_retrieval
        )
        if not confirm_enum_impact(collect=collect, dump_ntds=dump_ntds):
            print_warning("Enumeration cancelled.")
            return False
        
        #-----------------------------------------------------------------------
        # DOMAIN ENUMERATION
        #-----------------------------------------------------------------------
        print_section("Domain")

        hostname, domain = identify_domain_controller(dc_ip)

        dc_hostname = f"{hostname}.{domain}"
        dc_hostnames = [dc_hostname]
        dc_ips = [dc_ip]

        print_success(f"Identified Domain Controller: {dc_hostname}")
        print_success(f"Identified Domain: {domain}")

        #-----------------------------------------------------------------------
        # DOMAIN ACCOUNTS VALIDATION
        #-----------------------------------------------------------------------
        
        print_section("Credential Validation")

        if not dc_ips:
            raise RuntimeError("No domain controller IPs could be resolved.")

        dc_ip = dc_ips[0]

        # Standard user
        if validate_std:
            while True:
                try:
                    valid, pwned = validate_credentials(dc_ip, domain, std_user, std_pass)
                except AccountLockedError as exc:
                    print_error(f"Standard user: {exc}")
                    valid, pwned = False, False
                    break
                except (RuntimeError, CheckExecutionError) as exc:
                    print_error(f"Standard user LDAP validation could not be completed: {exc}")
                    valid, pwned = False, False
                else:
                    if not valid:
                        print_error("Standard user LDAP authentication failed.")
                if valid:
                    break
                console.print()
                retry = typer.confirm("Try again?", default=True)
                console.print()
                if not retry:
                    alternate = prompt_alternate_dc(dc_ip, domain)
                    if alternate is not None:
                        dc_ip, dc_hostname = alternate
                        continue
                    if not validate_da:
                        return False
                    print_warning(
                        "Skipping standard-user validation; enumeration will continue only "
                        "if the provided privileged account validates."
                    )
                    break
                std_pass = typer.prompt("Enter the Standard User password", hide_input=True)
                console.print()

            if valid:
                if pwned:
                    print_error("Standard user belongs to a privileged LDAP group.")
                    return False

                std_validated = True
                print_success(
                    "Standard user authenticated via LDAP (no checked privileged group found)."
                )

        # Domain Admin
        if validate_da:
            while True:
                try:
                    valid, pwned = validate_credentials(dc_ip, domain, da_user, da_pass)
                except AccountLockedError as exc:
                    print_error(f"Privileged account: {exc}")
                    break
                except (RuntimeError, CheckExecutionError) as exc:
                    print_error(str(exc))
                else:
                    if not valid:
                        print_error("Domain Admin LDAP authentication failed.")
                    elif not pwned:
                        print_error(
                            "Account authenticated via LDAP but no checked privileged group "
                            "was found."
                        )
                    else:
                        da_validated = True
                        print_success(
                            "Account authenticated via LDAP and matched a privileged group."
                        )
                        break
                if std_validated:
                    break
                alternate = prompt_alternate_dc(dc_ip, domain)
                if alternate is None:
                    break
                dc_ip, dc_hostname = alternate

            if not da_validated:
                completed = False
                if not std_validated:
                    return False
                print_warning("Continuing enumeration using the validated standard user.")
                if dump_ntds:
                    print_warning("NTDS dump skipped because privileged access was not confirmed.")
                    dump_ntds = False

        standard_user_directory_status = "not_checked"
        if da_validated and std_user and not std_validated:
            try:
                standard_user_directory_status = lookup_standard_user_status(
                    dc_ip, domain, std_user, da_user, da_pass
                )
            except (CheckExecutionError, RuntimeError, ValueError) as exc:
                standard_user_directory_status = "unknown"
                print_error(
                    f"Unable to look up the standard account using privileged LDAP: {exc}"
                )
            else:
                if standard_user_directory_status == "found_enabled":
                    print_success(
                        "Privileged LDAP lookup found the standard account and it is enabled. "
                        "The standard credentials were not validated."
                    )
                elif standard_user_directory_status == "found_disabled":
                    print_warning(
                        "Privileged LDAP lookup found the standard account, but it is disabled. "
                        "The standard credentials were not validated."
                    )
                else:
                    print_warning(
                        "Privileged LDAP lookup did not find the standard account. "
                        "The standard credentials were not validated."
                    )

        if not validate_std and not validate_da:
            raise RuntimeError(
                "At least one authenticated account must be provided."
            )
        if not std_validated and not da_validated:
            return False

        #-----------------------------------------------------------------------
        # DOMAIN CONTROLLER ENUMERATION
        #-----------------------------------------------------------------------

        print_section("Domain Controllers")

        # Use whichever account was validated
        ldap_user = ""
        ldap_pass = ""

        if std_validated:
            ldap_user = std_user
            ldap_pass = std_pass

        elif da_validated:
            ldap_user = da_user
            ldap_pass = da_pass

        domain_controllers = enumerate_domain_controllers(
            dc_ip,
            domain,
            ldap_user,
            ldap_pass,
        )

        dc_hostnames = [
            hostname
            for hostname, _
            in domain_controllers
        ]

        dc_ips = [
            ip
            for _, ip
            in domain_controllers
        ]

        # Write results into disk
        write_results(domain, dc_hostnames, dc_ips,)

        print_success(
            f"Identified {len(domain_controllers)} Domain Controller(s)."
        )
        console.print()

        table = Table()

        table.add_column("Hostname", style="green")
        table.add_column("IP Address", style="cyan")

        for hostname, ip in domain_controllers:
            table.add_row(hostname, ip)

        console.print(table)

        #-----------------------------------------------------------------------
        # SESSION METADATA
        #-----------------------------------------------------------------------
        session_data = {
            "domain": domain,

            "dc_ip": dc_ip,
            "dc_hostname": dc_hostname,
            "dc_ips": dc_ips,
            "dc_hostnames": dc_hostnames,
            "dc_controllers": [
                {"hostname": hostname, "ip": ip}
                for hostname, ip in domain_controllers
            ],
            "dc_count": len(dc_hostnames),

            "standard_user": std_user,
            "standard_user_validated": std_validated,
            "standard_user_directory_status": standard_user_directory_status,

            "domain_admin": da_user,
            "da_validated": da_validated,

            "domain_users_exported": False,
            "domain_users_count": 0,
            "domain_users_filtered_count": 0,
            "excluded_users": sorted(
                account.lower() for account in [std_user, da_user] if account
            ),

            "domain_computers_exported": False,
            "domain_computers_count": 0,
            "domain_computers_skipped": 0,

            "rusthound_collected": False,

            "ntds_dumped": False,
            "ntds_attempted": False,

        }

        session_data["generate_scp_retrieval"] = (generate_scp_retrieval)

        save_session(session_data)

        #-----------------------------------------------------------------------
        # DOMAIN DATA COLLECTION
        #-----------------------------------------------------------------------
        
        print_section("Domain Data Collection")

        # Filter testing accounts
        excluded_users = {
            account.lower()
            for account in [std_user, da_user]
            if account
        }

        with progress("[cyan]Exporting domain users..."):
            user_count, filtered_count = export_domain_users(
                dc_ip,
                ldap_user,
                ldap_pass,
                excluded_users,
                domain,
            )

        session_data["domain_users_exported"] = True
        session_data["domain_users_count"] = user_count
        session_data["domain_users_filtered_count"] = filtered_count
        session_data["excluded_users"] = sorted(excluded_users)
        save_session(session_data)

        # Print filtered accounts to stdout
        excluded_count = (user_count - filtered_count)
        print_success(f"Exported {filtered_count}/{user_count} domain users.")
        print_info(
            f"Filtered {excluded_count} testing account(s): "
            + ", ".join(sorted(excluded_users))
        )

        with progress("[cyan]Exporting computer accounts..."):
            computer_count, computers_skipped = export_domain_computers(
                domain, 
                dc_ip, 
                ldap_user, 
                ldap_pass,
            )

        session_data["domain_computers_exported"] = computers_skipped == 0
        session_data["domain_computers_count"] = computer_count
        session_data["domain_computers_skipped"] = computers_skipped
        if computers_skipped:
            completed = False
            print_warning(
                f"Exported {computer_count} computer hostnames, but {computers_skipped} "
                "computer accounts had no usable hostname. The inventory is incomplete; "
                "dependent checks will be blocked. See evidence/enum-domain-computers.txt "
                "for the LDAP results."
            )
        else:
            print_success(f"Exported {computer_count} computer accounts.")

        session_data["excluded_users"] = sorted(excluded_users)
        session_data["domain_users_filtered_count"] = filtered_count

        save_session(session_data)

        #-----------------------------------------------------------------------
        # BLOODHOUND DATA COLLECTION
        #-----------------------------------------------------------------------

        retrieval_files: list[Path] = []
        if collect:

            print_section("BloodHound Collection")

            output_dir = get_artefacts_dir()
            before = _artefact_snapshot(output_dir, "*.zip") if generate_scp_retrieval else {}
            with console.status("[cyan]Collecting BloodHound data..."):
                success = run_rusthound( domain, dc_ip, ldap_user, ldap_pass)

            if success:
                session_data["rusthound_collected"] = True
                if generate_scp_retrieval:
                    collected = _new_artefacts(output_dir, "*.zip", before)
                    if not collected:
                        print_warning("No new or updated BloodHound ZIP was found for retrieval.")
                    retrieval_files.extend(collected)
                save_session(session_data)
            else:
                completed = False

        #-----------------------------------------------------------------------
        # NTDS DUMP
        #-----------------------------------------------------------------------
        
        if dump_ntds:

            print_section("NTDS Dump")
            
            if not session_data["da_validated"]:
                print_error("A validated Domain Admin account is required.")

            else:
                output_dir = get_artefacts_dir()
                session_data["ntds_attempted"] = True
                dumped = _dump_ntds(
                    domain, da_user, da_pass,
                    [dc_ip, *dc_ips], output_dir,
                )
                if dumped:
                    output_file, dump_dc = dumped
                    session_data["ntds_dumped"] = True
                    session_data["ntds_dc"] = dump_dc
                    if generate_scp_retrieval:
                        retrieval_files.append(output_file)
                    print_success(f"NTDS dump completed using {dump_dc}.")
                else:
                    print_error("NTDS dump failed; no complete dump was collected.")
                    completed = False
                save_session(session_data)

        #-----------------------------------------------------------------------
        # SCP COMMAND & SUMMARY TABLE
        #-----------------------------------------------------------------------
        
        if generate_scp_retrieval:
            generate_scp_command(retrieval_files)
        
        print_summary(session_data)
        return completed


    except Exception as exc:
        print_error(str(exc))
        return False