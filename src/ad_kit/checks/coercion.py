"""
Authentication coercion assessment checks.
"""

from ad_kit.core.checks import run_check
from ad_kit.core.util import get_artefacts_dir


def extract_hostname(
    line: str,
) -> str | None:
    """
    Extract the target hostname from NetExec module output.

    Args:
        line:
            NetExec output line.

    Returns:
        Uppercase hostname if successfully parsed, otherwise None.
    """

    parts = line.split()

    if len(parts) < 4:
        return None

    return parts[3].upper()


def coercion_check(
    username: str,
    password: str,
    dc_ip: str,
) -> dict:
    """
    Identify Domain Controllers exposing authentication coercion techniques.

    PrinterBug is reported by NetExec's `coerce_plus` module alongside
    PetitPotam, DFSCoerce, and MSEven, so no separate Print Spooler probe runs.

    Args:
        username:
            LDAP username.

        password:
            LDAP password.

        dc_ip:
            DNS server for resolving Domain Controller hostnames.

    Returns:
        Dictionary containing identified coercion techniques per DC.
    """

    targets = str(
        get_artefacts_dir()
        / "dc-hostnames.txt"
    )

    coercion_output = run_check(
        "coercion-plus",
        [
            "nxc", "smb", targets, "-u", username, "-p", password,
            "--dns-server", dc_ip, "-M", "coerce_plus",
        ],
        nxc_progress=True,
    )

    coercion_dcs: dict[str, set[str]] = {}

    for line in coercion_output.splitlines():

        if "VULNERABLE," not in line:
            continue

        hostname = extract_hostname(line)
        
        if hostname is None:
            continue

        technique = line.split("VULNERABLE,", 1)[1].strip()

        coercion_dcs.setdefault(hostname, set()).add(technique)

    return {
        "coercion_dcs": {
            host: sorted(techniques)
            for host, techniques
            in sorted(coercion_dcs.items())
        },
    }