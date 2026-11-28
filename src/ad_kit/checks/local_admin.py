"""
Local Administrator access assessment checks.
"""

from ad_kit.checks.smb import filter_hosts_without_dns
from ad_kit.core.checks import get_evidence_dir, load_dc_hostnames, run_check
from ad_kit.core.util import get_artefacts_dir
from ad_kit.reporting.results import record_incomplete


def local_admin_check(
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
) -> dict:
    """
    Determine whether the supplied user has local administrator access on any 
    domain-joined hosts.

    Args:
        dc_ip:
            Domain Controller IP address.

        domain:
            Active Directory domain name.

        username:
            Domain username.

        password:
            Domain password.

    Returns:
        Dictionary containing identified hosts where local administrator access 
        was detected.
    """

    hosts_file = get_artefacts_dir() / "domain-computers.txt"

    if not hosts_file.exists():

        output = run_check(
            "local-admin-computers",
            [
                "nxc",
                "ldap",
                dc_ip,
                "-u",
                username,
                "-p",
                password,
                "--computers",
            ],
        )

        fqdns = []

        for line in output.splitlines():

            parts = line.split()

            if len(parts) < 5:
                continue

            computer = parts[4]

            if not computer.endswith("$"):
                continue

            fqdns.append(f"{computer.rstrip('$')}.{domain}")

        hosts_file.write_text(
            "\n".join(sorted(set(fqdns))) + "\n",
            encoding="utf-8",
        )

    hosts = [line.strip() for line in hosts_file.read_text(encoding="utf-8").splitlines()
             if line.strip()]
    targets, no_dns_hosts, dns_errors = filter_hosts_without_dns(hosts, dc_ip, domain)
    for host, error in dns_errors:
        record_incomplete("Local administrator DNS lookup", host, error, notify=False)
    if not targets:
        return {"hosts": [], "domain_controllers": [], "no_dns_hosts": no_dns_hosts}

    targets_file = get_evidence_dir() / "local-admin-targets.txt"
    targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    output = run_check(
        "local-admin-access",
        [
            "nxc",
            "smb",
            str(targets_file),
            "-u",
            username,
            "-p",
            password,
            "--dns-server",
            dc_ip,
        ],
        nxc_progress=True,
    )

    dc_hostnames = {dc.rstrip(".").casefold() for dc in load_dc_hostnames()}
    dc_short_names = {dc.split(".", 1)[0] for dc in dc_hostnames}

    workstation_access = set()
    dc_access = set()

    for line in output.splitlines():

        if "(Pwn3d!)" not in line:
            continue

        parts = line.split()

        if len(parts) < 4:
            continue

        hostname = parts[3].strip()

        if hostname.rstrip(".").casefold() in dc_hostnames | dc_short_names:

            dc_access.add(hostname)

        else:

            workstation_access.add(hostname)

    return {
        "hosts": sorted(workstation_access),
        "domain_controllers": sorted(dc_access),
        "no_dns_hosts": no_dns_hosts,
    }