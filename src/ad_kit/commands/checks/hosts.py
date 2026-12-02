import re

from rich.table import Table

from ad_kit.checks.nopac import nopac_check, nopac_status_label
from ad_kit.checks.scriptpath import scriptpath_check
from ad_kit.core.checks import capture_check_evidence, format_check_evidence, get_evidence_dir
from ad_kit.core.console import console, print_info, print_section
from ad_kit.core.finding import CommentaryExcerpt, ScreenshotStep
from ad_kit.core.util import count_form, escape_evidence_value, progress, require_session
from ad_kit.reporting.results import record_findings, record_incomplete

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
            f"[{status_style}]{nopac_status_label(result['status'])}[/{status_style}]",
        )

    console.print(table)
    for finding in findings:
        finding.evidence_introduction = (
            "The following response-size differences were observed:"
        )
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
            output = format_check_evidence(record)
            extra_dcs = len(finding.affected_assets) - 1
            if extra_dcs:
                output += (
                    f"\n(+{extra_dcs} more affected {count_form(extra_dcs, 'DC', 'DCs')})"
                )
            if std_pass:
                output = output.replace(std_pass, "[REDACTED]")
            finding.screenshot_steps.append(ScreenshotStep(
                "NoPAC ticket comparison (sizes in bytes)", output,
                highlights=(
                    r"^TGT with PAC size (?P<hl>\d+)$",
                    r"^TGT without PAC size (?P<hl>\d+)$",
                    r"^Result: (?P<hl>Indicator observed)$",
                ),
            ))
            finding.commentary_evidence_intro = (
                "A captured ticket-size comparison was:"
            )
            finding.commentary_excerpts.append(CommentaryExcerpt("", output, "text"))
            break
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
                return escape_evidence_value(
                    value.replace(std_pass, "[REDACTED]") if std_pass else value
                ).replace("\\\\", "\\")

            screenshot_steps.append(ScreenshotStep(
                "Writable logon script",
                "\n".join((
                    "Source: authenticated SMB file-handle probe",
                    f"Operator: {safe(standard_user)}",
                    "",
                    f"Assigned account: {safe(result['username'])}",
                    f"Script: {safe(result['resolved_path'])}",
                    "Granted access: " + safe(", ".join(result.get("access", [])) or "write or append"),
                )),
                highlights=(
                    r"^Script: (?P<hl>.+)$", r"^Granted access: (?P<hl>.+)$",
                ),
                wide=True, wrap=False,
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
            finding.commentary_evidence_intro = (
                "A summary of the captured SMB access-check results was:"
            )
            finding.commentary_excerpts.append(
                CommentaryExcerpt("", screenshot_steps[0].output, "text")
            )
        finding.commentary_note_after_evidence = True
        for path, error in sorted(incomplete_paths):
            def code(value: str) -> str:
                if std_pass:
                    value = value.replace(std_pass, "[REDACTED]")
                value = value.replace("\r", " ").replace("\n", " ")
                fence = "`" * (max((len(m) for m in re.findall(r"`+", value)), default=0) + 1)
                return f"{fence}{' ' if value.startswith('`') else ''}{value}" \
                    f"{' ' if value.endswith('`') else ''}{fence}"

            finding.commentary_note = (
                finding.commentary_note.rstrip()
                + f"\n\nSMB inspection of {code(path)} also reported: {code(error)}."
            )
    record_findings(findings)
