"""Local Administrator access assessment checks using direct Impacket SMB."""

import re

import dns.exception
from impacket import nt_errors
from impacket.nmb import NetBIOSError, NetBIOSTimeout
from impacket.smbconnection import SessionError, SMBConnection

from ad_kit.checks.ldap import authenticated_ldap_search, ldap_attributes
from ad_kit.checks.smb import _resolve_host, filter_hosts_without_dns
from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    get_evidence_dir,
    load_dc_hostnames,
)
from ad_kit.core.util import get_artefacts_dir, parallel_items
from ad_kit.reporting.results import record_incomplete

_ERRORS = (
    OSError,
    EOFError,
    ValueError,
    UnicodeError,
    KeyError,
    TypeError,
    IndexError,
    SessionError,
    NetBIOSError,
    NetBIOSTimeout,
    dns.exception.DNSException,
)


def _redact(text: str, password: str) -> str:
    return text.replace(password, "[REDACTED]") if password else text


def _evidence(name: str, lines: list[str], password: str = "") -> None:
    output = _redact("\n".join(lines), password)
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(name, [], output, "")])


def _export_computers(dc_ip: str, domain: str, username: str, password: str) -> None:
    """Rebuild the computer inventory from an authenticated LDAP search."""
    entries, _ = authenticated_ldap_search(
        "local-admin-computers",
        dc_ip,
        domain,
        username,
        password,
        "(sAMAccountType=805306369)",
        ["sAMAccountName"],
    )
    computers: list[str] = []
    for entry in entries:
        names = ldap_attributes(entry).get("samaccountname", [])
        if len(names) != 1:
            raise ValueError("LDAP returned a computer without a unique account name.")
        name = names[0].decode("utf-8").strip()
        if not re.fullmatch(r"[A-Za-z0-9-]+\$", name):
            raise ValueError(
                "LDAP returned a computer name that cannot be exported as a host."
            )
        computers.append(f"{name[:-1].upper()}.{domain.rstrip('.').upper()}")
    hosts_file = get_artefacts_dir() / "domain-computers.txt"
    hosts_file.write_text("\n".join(sorted(set(computers))) + "\n", encoding="utf-8")
def _probe_local_admin(
    host: str, dc_ip: str, domain: str, username: str, password: str,
) -> tuple[str, list[str]]:
    """Probe one host for local administrator access via an ADMIN$ connection."""
    lines = [
        f"Target: {host}",
        "Method: authenticated SMB login and ADMIN$ connection (no files created)",
    ]
    connection = None
    try:
        address = _resolve_host(host, dc_ip, domain)
        connection = SMBConnection(host, address, timeout=10)
        if "\\" in username:
            login_domain, login_user = username.split("\\", 1)
        elif "@" in username:
            login_user, login_domain = username.rsplit("@", 1)
        else:
            login_user, login_domain = username, domain
        try:
            connection.login(login_user, password, login_domain)
        except SessionError as exc:
            lines.append(f"Error: SMB login failed: {_redact(str(exc), password)}")
            return "error", lines
        if connection.isGuestSession():
            lines.append(
                "Result: login mapped to a Guest session; local administrator access "
                "could not be assessed"
            )
            return "error", lines
        try:
            connection.connectTree("ADMIN$")
        except SessionError as exc:
            if exc.getErrorCode() == nt_errors.STATUS_ACCESS_DENIED:
                lines.append(
                    "Result: ADMIN$ share connection denied "
                    "(no local administrator access indicated)"
                )
                return "not-admin", lines
            lines.append(
                f"Error: ADMIN$ connection failed: {_redact(str(exc), password)}"
            )
            return "error", lines
        lines.append(
            "Result: ADMIN$ share connection succeeded "
            "(indicates local administrator access)"
        )
        return "admin", lines
    except _ERRORS as exc:
        lines.append(
            f"Error: SMB probe failed ({type(exc).__name__}): {_redact(str(exc), password)}"
        )
        return "error", lines
    finally:
        if connection is not None:
            try:
                connection.close()
            except _ERRORS as exc:
                lines.append(f"Error: SMB connection close failed: {exc}")


def local_admin_check(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> dict:
    """Determine whether the supplied user has local administrator access on hosts."""

    hosts_file = get_artefacts_dir() / "domain-computers.txt"

    if not hosts_file.exists():
        _export_computers(dc_ip, domain, username, password)

    hosts = [
        line.strip()
        for line in hosts_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    targets, no_dns_hosts, dns_errors = filter_hosts_without_dns(hosts, dc_ip, domain)
    for host, error in dns_errors:
        record_incomplete("Local administrator DNS lookup", host, error, notify=False)
    if not targets:
        return {"hosts": [], "domain_controllers": [], "no_dns_hosts": no_dns_hosts}

    probes = parallel_items(
        targets,
        "Checking local administrator access",
        lambda host: _probe_local_admin(host, dc_ip, domain, username, password),
    )

    dc_hostnames = {dc.rstrip(".").casefold() for dc in load_dc_hostnames()}
    dc_short_names = {dc.split(".", 1)[0] for dc in dc_hostnames}

    workstation_access: set[str] = set()
    dc_access: set[str] = set()
    for host, (status, lines) in zip(targets, probes):
        _evidence(f"local-admin-{host}", lines, password)
        if status == "admin":
            if host.rstrip(".").casefold() in dc_hostnames | dc_short_names:
                dc_access.add(host)
            else:
                workstation_access.add(host)
        elif status == "not-admin":
            record_incomplete(
                "Local administrator access",
                host,
                "ADMIN$ access denied; administrator status was not confirmed",
                notify=False,
            )
        elif status == "error":
            reason = next(
                (line[len("Error: "):] for line in lines if line.startswith("Error: ")),
                "SMB probe failed",
            )
            record_incomplete("Local administrator access", host, reason)

    return {
        "hosts": sorted(workstation_access),
        "domain_controllers": sorted(dc_access),
        "no_dns_hosts": no_dns_hosts,
    }