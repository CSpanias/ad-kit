import re
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from datetime import UTC, datetime

import dns.exception
import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from ad_kit.checks.autologon import autologon_check
from ad_kit.checks.nopac import nopac_check, nopac_status_label
from ad_kit.checks.scriptpath import scriptpath_check
from ad_kit.checks.smb import _resolve_host
from ad_kit.core.checks import capture_check_evidence, format_check_evidence, get_evidence_dir
from ad_kit.core.console import console, print_info, print_section, print_warning
from ad_kit.core.exceptions import ADKitError
from ad_kit.core.finding import CommentaryExcerpt, EvidenceTable, Finding
from ad_kit.core.findings import load_finding
from ad_kit.core.util import (
    count_form,
    escape_evidence_value,
    get_artefacts_dir,
    progress,
    require_session,
    unique_hosts,
)
from ad_kit.reporting.results import record_findings, record_incomplete, record_observation

from .credentials import (
    authenticate_domain_admin,
    authenticate_standard_user,
    domain_admin_available,
    standard_user_available,
)


def run_autologon_checks(
    std_pass: str | None = None, *, output: Console | None = None,
    stage: Callable[[str], None] | None = None,
    prompt_context: Callable[[], AbstractContextManager[None]] | None = None,
) -> None:
    """Assess discovered computers sequentially so service prompts stay interactive."""
    was_quiet = console.quiet
    console.quiet = False
    try:
        _run_autologon_checks(
            std_pass, output=output, stage=stage, prompt_context=prompt_context,
        )
    except (ADKitError, OSError, ValueError, RuntimeError) as error:
        if output is None:
            print_warning(f"AutoLogon not assessed: {error}")
        else:
            output.print()
            output.print(f"[yellow][!] AutoLogon not assessed: {escape(str(error))}[/yellow]")
        record_observation("No finding reported; AutoLogon could not be assessed")
    finally:
        console.quiet = was_quiet


def _run_autologon_checks(
    std_pass: str | None, *, output: Console | None = None,
    stage: Callable[[str], None] | None = None,
    prompt_context: Callable[[], AbstractContextManager[None]] | None = None,
) -> None:
    display = output if output is not None else console
    needs_spacing = False

    def separate_output() -> None:
        nonlocal needs_spacing
        if needs_spacing:
            display.print()
        needs_spacing = True

    def warn(message: str) -> None:
        separate_output()
        if output is None:
            print_warning(message)
        else:
            display.print(f"[yellow][!] {escape(message)}[/yellow]")

    def info(message: str) -> None:
        separate_output()
        if output is None:
            print_info(message)
        else:
            display.print(f"[cyan][*] {escape(message)}[/cyan]")

    session = require_session()
    standard_user = None
    username = session.get("standard_user")
    if username and (std_pass is not None or standard_user_available() is not False):
        if std_pass is None:
            std_pass = authenticate_standard_user(trailing_blank=False)
        standard_user = (username, std_pass)
    domain_admin = None
    if domain_admin_available() is True:
        domain_admin = authenticate_domain_admin()
    if standard_user is None and domain_admin is None:
        warn("AutoLogon not assessed: no credentials were supplied.")
        record_observation("No finding reported; no credentials supplied")
        return

    hosts = list(session.get("dc_hostnames") or [])
    if session.get("dc_hostname"):
        hosts.append(session["dc_hostname"])
    for filename in ("domain-computers.txt", "dc-hostnames.txt"):
        path = get_artefacts_dir() / filename
        if path.is_file():
            hosts.extend(path.read_text(encoding="utf-8").splitlines())
    hosts.extend(session.get("dc_ips") or [session["dc_ip"]])
    targets = unique_hosts(hosts)
    # Do not assess the same DC twice when both its hostname and IP are known.
    addresses: set[str] = set()
    findings: dict[str, Finding] = {}
    assessed = attempted = 0

    def confirm(message: str) -> bool:
        nonlocal needs_spacing
        with (prompt_context() if prompt_context is not None else nullcontext()):
            warn("Service changes may affect other users; restoration can fail.")
            display.print()
            display.print(f"{message} [Y/n]:", markup=False)
            approved = typer.confirm("", default=True, show_default=False, prompt_suffix="")
            display.print()
            needs_spacing = False
        return approved

    for host in targets:
        try:
            address = _resolve_host(host, session["dc_ip"], session["domain"])
        except (OSError, ValueError, dns.exception.DNSException) as error:
            warn(f"{host}: AutoLogon target resolution failed ({type(error).__name__}).")
            continue
        if address in addresses:
            continue
        addresses.add(address)
        attempted += 1
        service_actions: set[str] = set()
        transcript = [
            f"Started UTC: {datetime.now(UTC).isoformat()}\n"
            f"Target: {host}\nAddress: {address}\n"
            f"Standard User: {standard_user[0] if standard_user else 'Not supplied'}\n"
            f"Domain Administrator: {domain_admin[0] if domain_admin else 'Not supplied'}"
        ]

        def service_control(role: str, action: str) -> None:
            if role == "Standard User":
                service_actions.add(action)

        result = autologon_check(
            host, address, session["domain"], standard_user, domain_admin,
            confirm, warn, service_control, stage, transcript,
        )
        transcript.append(f"Completed UTC: {datetime.now(UTC).isoformat()}")
        if result is None:
            result_text = "Result: Winlogon password storage not assessed"
        else:
            result_text = (
                f"Result: registry query completed\nAccess: {result.role}\n"
                f"Method: {result.method}\nAutoLogon enabled: {'Yes' if result.enabled else 'No'}\n"
                f"DefaultPassword: {'present and nonempty' if result.password_present else 'absent or empty'}\n"
                f"Password value: {result.password if result.password_present else '(absent or empty)'}"
            )
        # Authentication secrets remain redacted in transcripts, while the final
        # discovered-password result is deliberately retained for manual testing.
        raw_transcript = "\n\n".join(transcript)
        for supplied in (standard_user, domain_admin):
            if supplied is not None and supplied[1]:
                raw_transcript = raw_transcript.replace(supplied[1], "[REDACTED]")
        raw_transcript += (
            f"\n\n{result_text}\n\nConfirmed Standard User service actions: "
            + (", ".join(sorted(service_actions)) or "None")
        )
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
        try:
            evidence_file = get_evidence_dir() / f"autologon-{safe_name}.txt"
            with evidence_file.open("w", encoding="utf-8") as evidence:
                evidence_file.chmod(0o600)
                evidence.write(raw_transcript + "\n")
        except OSError as error:
            warn(f"{host}: AutoLogon evidence could not be saved ({type(error).__name__}).")
        if service_actions:
            finding = findings.get("AUTOLOGON-003")
            if finding is None:
                finding = load_finding("autologon", "AUTOLOGON-003")
                finding.evidence_table = EvidenceTable(
                    "Standard User credentials performed the following service changes:",
                    ("Host", "Service", "Confirmed actions"),
                    [],
                )
                finding.show_affected_assets = False
                finding.evidence_in_commentary = True
                findings[finding.id] = finding
            if finding.evidence_table is None:
                raise RuntimeError("AutoLogon service evidence table was not initialised.")
            actions = ", ".join(sorted(service_actions))
            finding.affected_assets.append(host)
            finding.evidence_table.rows.append((host, "RemoteRegistry", actions))
        if result is None:
            continue
        assessed += 1
        password_status = (
            "present and nonempty (value redacted)"
            if result.password_present else "absent or empty"
        )
        info(
            f"{host}: {result.role} registry query completed via {result.method}. "
            f"DefaultPassword: {password_status}. "
            f"AutoLogon enabled: {'Yes' if result.enabled else 'No'}."
        )
        if not result.password_present:
            continue
        finding_id = "AUTOLOGON-001" if result.role == "Standard User" else "AUTOLOGON-002"
        finding = findings.get(finding_id)
        if finding is None:
            finding = load_finding("autologon", finding_id)
            finding.evidence_table = EvidenceTable(
                "The following hosts contained a nonempty Winlogon password value:",
                ("Host", "Access", "Method", "AutoLogon enabled", "DefaultPassword"),
                [],
            )
            finding.show_affected_assets = False
            finding.evidence_in_commentary = True
            findings[finding_id] = finding
        finding.affected_assets.append(host)
        row = (
            host, result.role, result.method, "Yes" if result.enabled else "No",
            result.password_preview or "[REDACTED]",
        )
        if finding.evidence_table is None:
            raise RuntimeError("AutoLogon evidence table was not initialised.")
        finding.evidence_table.rows.append(row)
    record_findings(list(findings.values()))
    record_observation(
        f"Winlogon registry assessed on {assessed}/{attempted} targets; "
        "unsuccessful routes omitted from report"
    )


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
    evidence_samples: list[CommentaryExcerpt] = []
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

            evidence_samples.append(CommentaryExcerpt("Writable logon script", "\n".join((
                    "Source: authenticated SMB file-handle probe",
                    f"Operator: {safe(standard_user)}",
                    "",
                    f"Assigned account: {safe(result['username'])}",
                    f"Script: {safe(result['resolved_path'])}",
                    "Granted access: " + safe(", ".join(result.get("access", [])) or "write or append"),
                ))))
    if len(evidence_samples) > 1:
        evidence_samples[0].output += f"\n\n(+{len(evidence_samples) - 1} more scripts)"
        del evidence_samples[1:]
    (get_evidence_dir() / "scriptpath-permissions.txt").write_text(
        "\n".join(evidence_lines),
        encoding="utf-8",
    )

    for path, error in sorted(incomplete_paths):
        record_incomplete("scriptPath", path, error, notify=False)

    for finding in findings:
        if evidence_samples:
            finding.commentary_excerpts.append(
                CommentaryExcerpt(
                    "A summary of the captured SMB access-check results was:",
                    evidence_samples[0].output, "text",
                )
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
