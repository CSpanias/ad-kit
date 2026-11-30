import re

from rich.table import Table

from ad_kit.checks.nopac import nopac_check
from ad_kit.checks.scriptpath import scriptpath_check
from ad_kit.core.checks import capture_check_evidence, get_evidence_dir
from ad_kit.core.console import console, print_info, print_section
from ad_kit.core.finding import EvidenceTable, ScreenshotStep
from ad_kit.core.util import count_form, progress, require_session
from ad_kit.reporting.results import record_findings, record_incomplete, record_observation

from .credentials import authenticate_standard_user


def run_nopac_checks(
    std_pass: str | None = None,
) -> None:
    """
    Assess discovered Domain Controllers for NoPAC vulnerability indicators.
    """

    session_data = require_session()
    standard_user = session_data.get("standard_user", "")
    if not standard_user:
        print_info(
            "Skipping NoPAC check: no Standard User is configured for this "
            "session."
        )
        return

    if std_pass is None:
        console.print()
        std_pass = authenticate_standard_user(trailing_blank=False)

    dc_ips = sorted(set(session_data.get("dc_ips") or [session_data["dc_ip"]]))

    print_section("NoPAC Check")

    with capture_check_evidence() as evidence, progress(
        "Checking discovered Domain Controllers for NoPAC..."
    ):
        results, findings = nopac_check(
            dc_ips,
            standard_user,
            std_pass,
            session_data["domain"],
        )

    table = Table()
    table.add_column("Domain Controller", style="cyan")
    table.add_column("TGT with PAC (bytes)", style="green")
    table.add_column("TGT without PAC (bytes)", style="green")
    table.add_column("Assessment", style="yellow")

    for result in results:
        status_style = (
            "red"
            if result["status"] == "Vulnerable"
            else "green"
            if result["status"] == "Not vulnerable"
            else "yellow"
        )
        table.add_row(
            result["dc_ip"],
            (
                str(result["with_pac_size"])
                if result["with_pac_size"] is not None
                else "N/A"
            ),
            (
                str(result["without_pac_size"])
                if result["without_pac_size"] is not None
                else "N/A"
            ),
            f"[{status_style}]{result['status']}[/{status_style}]",
        )

    console.print(table)
    for finding in findings:
        names = {f"nopac-{host.replace(':', '-')}" for host in finding.affected_assets}
        for result in results:
            if f"nopac-{result['dc_ip'].replace(':', '-')}" not in names:
                continue
            name = f"nopac-{result['dc_ip'].replace(':', '-')}"
            record = next((record for record in evidence if record.name == name), None)
            if record is None:
                continue
            if result["with_pac_size"] is None or result["without_pac_size"] is None:
                continue
            target = (
                result["dc_ip"].replace(std_pass, "[REDACTED]")
                if std_pass else result["dc_ip"]
            )
            notes = [
                line for line in record.stdout.splitlines()
                if line.startswith(("Error:", "Skipped:"))
            ]
            if record.stderr:
                notes.append(record.stderr)
            if std_pass:
                notes = [line.replace(std_pass, "[REDACTED]") for line in notes]
            summary = (
                f"Domain controller: {target}\n"
                "Source: Kerberos ticket requests with and without a requested PAC\n"
                f"Assessment: {result['status']}"
            )
            if notes:
                summary += "\n\n" + "\n".join(notes)
            finding.screenshot_steps.append(ScreenshotStep(
                "NoPAC ticket comparison", summary,
                new_card=True,
                table=EvidenceTable("", ("Ticket request", "Observed size"), [
                    ("PAC requested", f"{result['with_pac_size']} bytes"),
                    ("PAC not requested", f"{result['without_pac_size']} bytes"),
                ]),
                highlighted_rows=(1,),
            ))
        if finding.screenshot_steps:
            finding.technical_details = (
                "Kerberos AS-REQ ticket sizes were compared using Impacket "
                "`getKerberosTGT` with and without requesting a PAC."
            )
    record_findings(findings)

def run_scriptpath_checks(
    std_pass: str | None = None,
) -> None:
    """Review user logon script paths and Standard User write access."""

    session_data = require_session()
    standard_user = session_data.get("standard_user", "")
    if not standard_user:
        print_info(
            "Skipping script-path checks: no Standard User is configured "
            "for this session."
        )
        return

    if std_pass is None:
        console.print()
        std_pass = authenticate_standard_user(trailing_blank=False)

    dc_ips = sorted(set(session_data.get("dc_ips") or [session_data["dc_ip"]]))
    dc_hostnames = session_data.get("dc_hostnames", [])

    print_section("User Logon Script Paths")

    with progress("Enumerating user logon script paths and permissions..."):
        results, findings = scriptpath_check(
            session_data["dc_ip"],
            dc_ips,
            dc_hostnames,
            session_data["domain"],
            standard_user,
            std_pass,
        )

    total = len(results)
    denied = sum(result["standard_user_writable"] == "No" for result in results)
    unknown = sum(result["standard_user_writable"] == "Unknown" for result in results)
    writable = sum(result["standard_user_writable"] == "Yes" for result in results)
    record_observation(
        f"{total} script {count_form(total, 'assignment', 'assignments')}: "
        f"{writable} writable, {denied} not writable, {unknown} unknown"
    )

    table = Table()
    table.add_column("User", style="cyan")
    table.add_column("ScriptPath", style="green")
    table.add_column("Resolved Path", style="yellow")
    table.add_column("Standard User Write", style="red")
    show_notes = any(result["error"] for result in results)
    if show_notes:
        table.add_column("Notes", style="white")

    if results:
        for result in results:
            write_access = result["standard_user_writable"]
            status_style = (
                "red"
                if write_access == "Yes"
                else "green"
                if write_access == "No"
                else "yellow"
            )
            row = [
                result["username"],
                result["script_path"],
                result["resolved_path"],
                f"[{status_style}]{write_access}[/{status_style}]",
            ]
            if show_notes:
                row.append(result["error"] or "")
            table.add_row(*row)
    else:
        table.add_row(
            "No scriptPath values found",
            "",
            "",
            "N/A",
        )

    console.print(table)

    evidence_lines: list[str] = []
    screenshot_steps: list[ScreenshotStep] = []
    incomplete_paths: set[tuple[str, str]] = set()
    for result in results:
        if result["error"]:
            incomplete_paths.add((result["resolved_path"], result["error"]))
        lines = [
            f"User: {result['username']}",
            f"ScriptPath: {result['script_path']}",
            f"Resolved Path: {result['resolved_path']}",
            f"Standard User Write Access: {result['standard_user_writable']}",
        ]
        if result["acl_entries"]:
            lines.append("ACL Entries:")
            lines.extend(f"  {entry}" for entry in result["acl_entries"])
        if result["error"]:
            lines.append(f"Notes: {result['error']}")
        evidence_lines.extend([
            *lines[:4],
            f"ACL Entries: {'; '.join(result['acl_entries']) or 'Unavailable'}",
            f"Notes: {result['error'] or 'None'}",
            "",
        ])
        if result["standard_user_writable"] == "Yes":
            def safe(value: str) -> str:
                return value.replace(std_pass, "[REDACTED]") if std_pass else value

            screenshot_steps.append(ScreenshotStep(
                "Writable logon script",
                table=EvidenceTable("", ("Field", "Observed value"), [
                    ("Assigned user", safe(result["username"])),
                    ("Script path", safe(result["script_path"])),
                    ("Resolved path", safe(result["resolved_path"])),
                    ("Standard user write access", safe(result["standard_user_writable"])),
                ]),
                highlighted_rows=(3,),
            ))
    if len(screenshot_steps) > 1:
        screenshot_steps[0].output += f"\n\n(+{len(screenshot_steps) - 1} more scripts)"
        del screenshot_steps[1:]
    (get_evidence_dir() / "scriptpath-permissions.txt").write_text(
        "\n".join(evidence_lines),
        encoding="utf-8",
    )

    for path, error in sorted(incomplete_paths):
        record_incomplete("scriptPath", path, error, notify=False)

    for finding in findings:
        finding.screenshot_steps.extend(screenshot_steps)
        if screenshot_steps:
            sample = next(result for result in results if result["standard_user_writable"] == "Yes")
            acl = "; ".join(sample["acl_entries"])
            error = sample["error"] or ""
            if std_pass:
                acl = acl.replace(std_pass, "[REDACTED]")
                error = error.replace(std_pass, "[REDACTED]")
            def code(value: str) -> str:
                value = value.replace("\r", " ").replace("\n", " ")
                fence = "`" * (max((len(m) for m in re.findall(r"`+", value)), default=0) + 1)
                return f"{fence}{' ' if value.startswith('`') else ''}{value}" \
                    f"{' ' if value.endswith('`') else ''}{fence}"

            finding.technical_details = (
                "The LDAP filter `(scriptPath=*)` was used to enumerate script paths. "
                "Write access and available ACL entries were checked over SMB."
                + (f"\n\n- Sample ACL entries: {code(acl)}" if acl else "")
                + (f"\n- Sample lookup note: {code(error)}" if error else "")
            )
    record_findings(findings)
