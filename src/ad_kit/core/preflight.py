"""Advisory prerequisites and impact summaries for assessment workflows."""

import json
import subprocess
from pathlib import Path
from shutil import which

import typer

from ad_kit.core.console import console, print_info, print_section, print_success, print_warning
from ad_kit.core.util import ARTEFACTS_DIR

CHECK_TOOLS: dict[str, tuple[tuple[str, ...], str]] = {
    "asreproast": (("GetNPUsers.py",), "impacket"),
    "kerberoast": (("GetUserSPNs.py",), "impacket"),
    "privileged": (("dacledit.py",), "impacket"),
    "dns": (("bloodyAD", "bloodyad"), "bloodyad"),
    "adcs": (("certipy",), "certipy"),
    "coercion": (("nxc", "netexec"), "netexec"),
}

CHECK_IMPACTS = {
    "autologon": (
        "AutoLogon executes read-only PowerShell over WinRM if SMB fails; "
        "RemoteRegistry changes require separate per-account approval."
    ),
    "maq": "MAQ may create a temporary computer account and attempt to remove it.",
    "dns": "DNS may create a temporary DNS record and attempt to remove it.",
    "asreproast": "AS-REP roasting requests and saves crackable Kerberos responses.",
    "kerberoast": "Kerberoasting requests and saves crackable service tickets.",
    "coercion": "Coercion actively probes authentication coercion methods on DCs.",
    "nopac": "NoPAC sends Kerberos vulnerability probes to DCs.",
}


def _warn_missing_tools(
    tools: list[tuple[tuple[str, ...], str]],
) -> bool:
    missing = False
    for executables, package in tools:
        if not any(which(executable) for executable in executables):
            missing = True
            label = " or ".join(executables)
            print_warning(
                f"'{label}' is not on PATH. Install it with "
                f"'ad-kit tools install {package}' and check 'ad-kit tools status'."
            )
    return missing


def _nxc_binary() -> str | None:
    for candidate in ("netexec", "nxc"):
        if which(candidate):
            return candidate
    return None


def configure_nxc() -> None:
    """Keep NetExec's credential-redacting audit mode enabled for its checks."""
    config = Path.home() / ".nxc" / "nxc.conf"
    if not config.exists():
        binary = _nxc_binary()
        if binary is not None:
            subprocess.run([binary, "--help"], capture_output=True, text=True, check=False)
    if not config.exists():
        print_warning("NetExec configuration not found; audit mode could not be configured.")
        return
    content = config.read_text(encoding="utf-8")
    if "audit_mode = *" in content:
        return
    updated = []
    found = False
    for line in content.splitlines():
        if line.startswith("audit_mode"):
            updated.append("audit_mode = *")
            found = True
        else:
            updated.append(line)
    if not found:
        updated.append("audit_mode = *")
    config.write_text("\n".join(updated) + "\n", encoding="utf-8")
    print_info("NetExec audit mode configured.")


def check_preflight(modules: list[str]) -> None:
    """Warn about known prerequisites without preventing partial execution."""
    print_section("Preflight")
    required = [CHECK_TOOLS[module] for module in modules if module in CHECK_TOOLS]
    missing = _warn_missing_tools(required)
    if "coercion" in modules and (which("nxc") or which("netexec")):
        configure_nxc()

    session_path = ARTEFACTS_DIR / "session.json"
    session = None
    if modules:
        try:
            session = json.loads(session_path.read_text(encoding="utf-8"))
            if not isinstance(session, dict):
                raise ValueError("session metadata is not an object")
        except (OSError, ValueError) as exc:
            print_warning(f"Cannot read assessment session ({exc}). Run 'ad-kit enum'.")
            session = None
            missing = True

    required_files: dict[str, set[str]] = {}
    for module in modules:
        if module in {"ldap", "smb", "delegation", "coercion"}:
            required_files.setdefault("dc-hostnames.txt", set()).add(module)
        if module == "smb":
            required_files.setdefault("domain-computers.txt", set()).add(module)
        if module == "asreproast":
            required_files.setdefault("domain-users-filtered.txt", set()).add(module)
    for filename, checks in required_files.items():
        if not (ARTEFACTS_DIR / filename).is_file():
            print_warning(
                f"{filename} is missing for {', '.join(sorted(checks))}. Run 'ad-kit enum'."
            )
            missing = True

    if session is not None:
        required_session = [("domain", "domain"), ("dc_ip", "Domain Controller IP")]
        for key, label in required_session:
            if not isinstance(session.get(key), str) or not session[key].strip():
                print_warning(f"Assessment session has no {label}. Run 'ad-kit enum'.")
                missing = True
        if any(module not in {"ldap", "smb", "asreproast"} for module in modules):
            user = session.get("standard_user")
            if not isinstance(user, str) or not user.strip():
                print_warning(
                    "No Standard User is configured for authenticated checks. Run 'ad-kit enum'."
                )
                missing = True
        for key, label, checks in (
            ("domain_computers_exported", "Domain computer", {"smb", "local-admin"}),
            ("domain_users_exported", "Domain user", {"asreproast"}),
        ):
            selected = checks.intersection(modules)
            if selected and session.get(key) is not True:
                print_warning(
                    f"{label} collection is incomplete for {', '.join(sorted(selected))}. "
                    "Run 'ad-kit enum'."
                )
                missing = True

    if not missing:
        print_success("Known local prerequisites are available.")
    else:
        print_info("Checks will continue; missing prerequisites may leave gaps in results.")


def enum_preflight(*, collect: bool, dump_ntds: bool, retrieval: bool) -> None:
    """Warn about tools required by the selected enumeration options."""
    print_section("Preflight")
    tools: list[tuple[tuple[str, ...], str]] = []
    if collect:
        tools.append((("rusthound-ce",), "rusthound"))
    if dump_ntds:
        tools.append((("secretsdump.py",), "impacket"))
    missing = _warn_missing_tools(tools)
    if retrieval and which("ip") is None:
        print_warning("'ip' is not on PATH; SCP retrieval address selection may fail.")
        missing = True
    if not missing:
        print_success("Known local prerequisites are available.")
    else:
        print_info("Enumeration will continue; missing tools may prevent selected steps.")


def confirm_check_impact(modules: list[str]) -> bool:
    """Describe the selected checks and confirm potentially impactful actions."""
    print_section("Assessment Impact")
    active = [m for m in dict.fromkeys(modules) if m in CHECK_IMPACTS]
    if not active:
        print_info("Selected checks query or probe targets; no test object creation is planned.")
        return True
    print_warning("Active checks may probe targets or create temporary objects: " + ", ".join(active) + ".")
    if "autologon" in modules:
        print_warning(CHECK_IMPACTS["autologon"])
    if "maq" in modules or "dns" in modules:
        print_warning("Cleanup can fail; manual removal may be required.")
    console.print()
    confirmed = typer.confirm("Continue with these checks?", default=True)
    if not confirmed:
        console.print()
    return confirmed


def confirm_enum_impact(*, collect: bool, dump_ntds: bool) -> bool:
    """Describe enumeration collection and confirm NTDS extraction."""
    print_section("Assessment Impact")
    print_info("Enumeration queries AD and saves collected account and computer data.")
    if collect:
        print_info("RustHound collection saves directory data for BloodHound.")
    if not dump_ntds:
        return True
    print_warning("NTDS extraction requests and saves sensitive password hashes.")
    console.print()
    confirmed = typer.confirm("Continue with enumeration and NTDS extraction?", default=False)
    if not confirmed:
        console.print()
    return confirmed
