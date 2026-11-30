import re
from ast import literal_eval
from collections.abc import Mapping, Sequence

from rich.table import Table
from rich.text import Text

from ad_kit.checks.asreproast import (
    asreproast_check,
    asreproast_privileged_check,
)
from ad_kit.checks.ldap import ldap_check
from ad_kit.checks.smb import (
    ShareAccess,
    filter_hosts_without_dns,
    smb_configuration_check,
    smb_share_access_check,
)
from ad_kit.checks.tombstone import tombstone_check
from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    capture_check_evidence,
    load_dc_hostnames,
    load_domain_computers,
)
from ad_kit.core.console import (
    account_group_table,
    console,
    object_text,
    print_info,
    print_section,
    print_warning,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.util import (
    count_form,
    count_text,
    get_artefacts_dir,
    parallel_items,
    progress,
    require_collected_data,
    require_session,
    track_items,
    unique_hosts,
)
from ad_kit.reporting.results import record_findings, record_incomplete

from .credentials import authenticate_standard_user

_SCREENSHOT_LIMIT = 5


def _inline_code(value: str) -> str:
    value = value.replace("\r", " ").replace("\n", " ")
    fence = "`" * (max((len(match) for match in re.findall(r"`+", value)), default=0) + 1)
    padding = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{padding}{value}{padding}{fence}"


def _set_technical_details(finding: Finding, details: list[tuple[str, str]]) -> None:
    finding.technical_details = "\n".join(
        f"- **{label}:** {_inline_code(value)}" for label, value in details if value
    )


def _lines_with_prefixes(output: str, prefixes: tuple[str, ...]) -> list[tuple[str, str]]:
    details = []
    for line in output.splitlines():
        for prefix in prefixes:
            if line.startswith(prefix):
                details.append((prefix.rstrip(": "), line[len(prefix):].strip()))
                break
    return details


def _screenshot_table(
    title: str,
    columns: tuple[str, ...],
    rows: Sequence[tuple[str, str]],
    *,
    output: str = "",
    highlighted_rows: tuple[int, ...] = (),
    omission_note: str = "",
) -> ScreenshotStep:
    note = omission_note
    if len(rows) > _SCREENSHOT_LIMIT:
        row_note = f"+{len(rows) - _SCREENSHOT_LIMIT} more rows not shown."
        note = " ".join(part for part in (row_note, omission_note) if part)
    return ScreenshotStep(
        title,
        output,
        highlighted_rows=highlighted_rows,
        table=EvidenceTable(
            "",
            columns,
            [tuple(row) for row in rows],
            display_limit=_SCREENSHOT_LIMIT,
            omission_note=note,
        ),
    )


def _unquote_evidence(value: str) -> str:
    try:
        parsed = literal_eval(value)
    except (SyntaxError, ValueError):
        return value
    return parsed if isinstance(parsed, str) else value


def _ldap_objects(output: str) -> tuple[list[str], list[dict[str, str]]]:
    context: list[str] = []
    objects: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in output.splitlines():
        if line.startswith("Object: "):
            current = {"Object": _unquote_evidence(line[len("Object: "):])}
            objects.append(current)
        elif current is not None and line.startswith("  ") and ": " in line:
            key, value = line.strip().split(": ", 1)
            current[key] = _unquote_evidence(value)
        else:
            context.append(line)
    return context, objects


def _shown_values(values: list[str], noun: str) -> str:
    shown = values[:_SCREENSHOT_LIMIT]
    if len(values) > _SCREENSHOT_LIMIT:
        shown = values[:_SCREENSHOT_LIMIT - 1]
        shown.append(f"(+{len(values) - len(shown)} more {noun})")
    return "\n".join(shown) if shown else "None returned"


def _show_anonymous_evidence(
    records: list[CheckEvidence], results: Sequence[Mapping[str, object]], protocol: str
) -> bool:
    if protocol == "smb":
        smb_sample: str | None = None
        best_rank = 3
        for result in results:
            if not (
                result["null_auth"] is True or result.get("guest_auth", False)
                or result.get("empty_auth", False)
            ):
                continue
            host = result["host"]
            if not isinstance(host, str):
                raise TypeError("SMB evidence host must be a string")
            record = next(
                (item for item in records if item.name == f"smb-anonymous-enumeration-{host}"),
                None,
            )
            if record is None:
                continue
            lines = record.stdout.splitlines()
            excerpt = []
            kinds = set()
            index = 0
            while index < len(lines):
                line = lines[index]
                excerpt.append(line)
                index += 1
                if line not in ("Shares:", "Users:"):
                    continue
                rows = []
                while index < len(lines) and lines[index].startswith("  "):
                    rows.append(lines[index])
                    index += 1
                if rows:
                    kinds.add(line[:-1].lower())
                excerpt.extend(rows[:10])
                if len(rows) > 10:
                    excerpt.append(f"... {len(rows) - 10} additional row(s) omitted.")
            rank = 0 if len(kinds) == 2 else 1 if "users" in kinds else 2
            if kinds and rank < best_rank:
                smb_sample = "\n".join(excerpt)
                best_rank = rank
                if rank == 0:
                    break
        if smb_sample is None:
            return False
        console.print()
        console.print(smb_sample, markup=False, highlight=False)
        return True

    for result in results:
        host = result["dc_hostname"]
        if result["anonymous_bind"] != "[red]✗ Permitted[/red]":
            continue
        ldap_record = next(
            (item for item in records if item.name == f"ldap-anonymous-users-{host}"),
            None,
        )
        if ldap_record is None:
            continue
        lines = ldap_record.stdout.splitlines()
        try:
            users_index = lines.index("Users:")
        except ValueError:
            continue
        rows = lines[users_index + 1:]
        if not rows:
            continue
        excerpt_lines = lines[:users_index + 1] + rows[:10]
        if len(rows) > 10:
            excerpt_lines.append(f"... {len(rows) - 10} additional row(s) omitted.")
        console.print(
            "\n[LDAP User Enumeration - Empty Credentials]\n",
            style="bold cyan",
            markup=False,
        )
        console.print("\n".join(excerpt_lines), markup=False, highlight=False)
        return True
    return False


def run_ldap_checks() -> None:
    """
    Execute LDAP security checks against all discovered
    Domain Controllers.

    This check evaluates LDAP signing requirements,
    LDAP channel binding enforcement, and anonymous
    LDAP bind permissions. Results are displayed in
    tabular format and any findings are written to a
    dedicated Markdown report.

    Findings are aggregated across all discovered
    Domain Controllers to provide a domain-wide view
    of LDAP security configuration.
    """

    print_section("LDAP Checks")

    with capture_check_evidence() as evidence, progress("Checking LDAP configuration..."):

        ldap_results, ldap_findings = ldap_check()

    table = Table()

    table.add_column("DC", style="cyan")
    table.add_column("LDAP Signing", style="green")
    table.add_column("Channel Binding", style="green")
    table.add_column("Anonymous User Enumeration", style="green")

    for result in ldap_results:

        table.add_row(
            result["dc_hostname"],
            result["signing"],
            result["channel_binding"],
            result["anonymous_bind"],
        )

    console.print(table)
    _show_anonymous_evidence(evidence, ldap_results, "ldap")

    for finding in ldap_findings:
        prefix = "ldap-anonymous-users-" if finding.id == "LDAP-003" else "ldap-"
        names = {f"{prefix}{host}" for host in finding.affected_assets}
        matching = [record for record in evidence if record.name in names]
        if matching:
            record = matching[0]
            target = next(
                (line for line in record.stdout.splitlines() if line.startswith("Target: ")),
                "",
            )
            extra_dcs = len(finding.affected_assets) - 1
            screenshot_context = target
            if extra_dcs > 0:
                screenshot_context += f"\n(+{extra_dcs} more DCs)"
            if finding.id == "LDAP-003":
                lines = record.stdout.splitlines()
                users_index = next(
                    (index for index, line in enumerate(lines) if line == "Users:"), None
                )
                users = []
                if users_index is not None:
                    users = [
                        line.strip() for line in lines[users_index + 1:]
                        if line.startswith("  ")
                    ]
                row_values = _lines_with_prefixes(
                    record.stdout,
                    ("Target: ", "Bind: ", "Bind response: ", "Filter: ",
                     "Search response: ", "Response: "),
                )
                result_rows = [
                    pair for pair in row_values if pair[0] in {"Bind response", "Search response"}
                ]
                screenshot_rows = [(label, value) for label, value in result_rows]
                user_row = len(screenshot_rows)
                screenshot_rows.append(("Returned accounts", _shown_values(users, "accounts")))
                if extra_dcs > 0:
                    screenshot_rows.append(("Additional affected DCs", str(extra_dcs)))
                finding.screenshot_steps.append(_screenshot_table(
                    finding.title,
                    ("Evidence", "Observed value"),
                    screenshot_rows,
                    output="\n".join(filter(None, (
                        screenshot_context,
                        *(
                            line for line in lines
                        if line.startswith(("Bind: ", "Filter: "))
                        ),
                    ))),
                    highlighted_rows=tuple(
                        index for index, (label, _) in enumerate(screenshot_rows)
                        if label in {"Bind response", "Search response"}
                    ) + (user_row,),
                ))
                details = row_values
                if users:
                    details.append(("Returned accounts", _shown_values(users, "accounts")))
                if extra_dcs > 0:
                    details.append(("Additional affected DCs", str(extra_dcs)))
                details.extend(
                    ("Error", line[len("Error: "):])
                    for line in lines if line.startswith("Error: ")
                )
            else:
                if finding.id == "LDAP-001":
                    record_lines = record.stdout.splitlines()
                    signing_index = next(
                        (
                            index for index, line in enumerate(record_lines)
                            if line.startswith("LDAP signing: ")
                        ),
                        None,
                    )
                    screenshot_rows = []
                    if signing_index is not None:
                        screenshot_rows.append((
                            "LDAP signing",
                            record_lines[signing_index][len("LDAP signing: "):],
                        ))
                        if (
                            signing_index + 1 < len(record_lines)
                            and record_lines[signing_index + 1].startswith("Response: ")
                        ):
                            screenshot_rows.append((
                                "Response",
                                record_lines[signing_index + 1][len("Response: "):],
                            ))
                else:
                    lines = record.stdout.splitlines()
                    screenshot_rows = []
                    for index, line in enumerate(lines):
                        if line.startswith("Channel binding: "):
                            screenshot_rows.append((
                                "Channel binding test", line[len("Channel binding: "):]
                            ))
                            if index + 1 < len(lines) and lines[index + 1].startswith("Response: "):
                                screenshot_rows.append((
                                    "Response",
                                    lines[index + 1][len("Response: "):],
                                ))
                    screenshot_rows.extend(_lines_with_prefixes(
                        record.stdout,
                        ("Channel binding result: ",
                         "Channel binding responses were inconclusive: "),
                    ))
                finding.screenshot_steps.append(_screenshot_table(
                    finding.title,
                    ("Evidence", "Observed value"),
                    screenshot_rows,
                    output=screenshot_context,
                    highlighted_rows=tuple(
                        index for index, (label, value) in enumerate(screenshot_rows)
                        if (
                            (finding.id == "LDAP-001" and label == "Response")
                            or (
                                finding.id == "LDAP-002"
                                and label == "Channel binding result"
                                and value.casefold() in {"never", "not enforced"}
                            )
                        ) and (
                            "succeeded" in value.casefold()
                            or value.casefold() in {"never", "not enforced"}
                        )
                    ),
                ))
                details = [("Target", target[len("Target: "):])] + screenshot_rows
                if extra_dcs > 0:
                    details.append(("Additional affected DCs", str(extra_dcs)))
            _set_technical_details(finding, details)
    record_findings(ldap_findings)

def run_tombstone_checks(
    std_pass: str | None = None,
) -> None:
    """
    Check whether the Standard User can query deleted AD objects.

    The check is read-only; it never restores or deletes objects.
    """

    session_data = require_session()
    standard_user = session_data.get("standard_user", "")
    if not standard_user:
        print_info(
            "Skipping deleted-object checks: no Standard User is configured "
            "for this session."
        )
        return

    if std_pass is None:
        console.print()
        std_pass = authenticate_standard_user(trailing_blank=False)

    dc_ips = sorted(set(session_data.get("dc_ips") or [session_data["dc_ip"]]))
    results = []
    findings = []

    console.print()
    with capture_check_evidence() as tombstone_evidence, progress(
        "Checking Standard User access to deleted objects..."
    ):

        for dc_ip in track_items(dc_ips, "Deleted-object domain controllers"):
            results.append(
                tombstone_check(
                    dc_ip,
                    standard_user,
                    std_pass,
                    session_data["domain"],
                )
            )

    print_section("Deleted AD Object Access")

    for result in results:
        deleted_objects = result["deleted_objects"]
        table = Table()
        table.add_column("Standard User Access", style="green")
        table.add_column("Named Objects", style="yellow")
        table.add_row(
            result["status"],
            object_text(
                result["sam_account_names"]
                if deleted_objects is not None and deleted_objects > 0
                else []
            ),
        )
        console.print(table)
        if deleted_objects is not None:
            print_info(
                f"A total of {deleted_objects} deleted "
                f"{count_form(deleted_objects, 'object was', 'objects were')} identified "
                f"on the {result['dc_hostname']} DC."
            )
        else:
            print_info(
                f"The number of deleted objects could not be determined on the "
                f"{result['dc_hostname']} DC."
            )
    if any(
        result["deleted_objects"] is not None
        and result["deleted_objects"] > len(result["sam_account_names"])
        for result in results
    ):
        print_info(
            "Only returned sAMAccountName values are listed; other objects may not have one."
        )

    accessible_objects = [
        result
        for result in results
        if result["deleted_objects"] is not None
        and result["deleted_objects"] > 0
    ]

    if accessible_objects:
        finding = load_finding("tombstone", "TOMB-001")
        affected = {result["dc_hostname"].rstrip(".").casefold() for result in accessible_objects}
        format_counted_commentary(
            finding, len(affected), "Domain Controller (DC)", "Domain Controllers (DCs)"
        )

        rows: list[tuple[str, ...]] = []
        for result in accessible_objects:
            dc_hostname = result["dc_hostname"]
            deleted_objects = result["deleted_objects"]
            names = result["sam_account_names"]
            shown = ", ".join(names[:4])
            if len(names) > 4:
                shown += f" (+{len(names) - 4} more)"
            rows.append((
                dc_hostname,
                str(deleted_objects),
                shown or "-",
            ))
            finding.affected_assets.append(dc_hostname)
        finding.evidence_table = EvidenceTable(
            f"The Standard User `{standard_user}` enumerated deleted objects on the "
            "following "
            f"{count_form(len(rows), 'Domain Controller (DC)', 'Domain Controllers (DCs)')}:",
            ("Host", "Deleted Objects", "sAMAccountNames"),
            rows,
        )
        finding.evidence_in_commentary = True
        finding.show_affected_assets = False

        finding.affected_assets = sorted(set(finding.affected_assets))
        technical_details = []
        for dc_ip, result in zip(dc_ips, results, strict=True):
            name = f"tombstone-{dc_ip.replace(':', '-')}"
            for record in tombstone_evidence:
                if result not in accessible_objects or record.name != name:
                    continue
                output = "\n".join(
                    "  description: [REDACTED]"
                    if line.lstrip().lower().startswith("description:") else line
                    for line in record.stdout.splitlines()
                )
                context, objects = _ldap_objects(output)
                object_rows: list[tuple[str, ...]] = [
                    (
                        item.get("Object", "-"),
                        item.get("sAMAccountName", "-"),
                        item.get("lastKnownParent", "-"),
                    )
                    for item in objects
                    if not item.get("Object", "").casefold().startswith("cn=deleted objects,")
                ]
                record_errors = [
                    ("Error", line[len("Error: "):])
                    for line in context if line.startswith("Error: ")
                ]
                technical = _lines_with_prefixes(
                    "\n".join(context),
                    ("Target: ", "Bind: ", "Bind response: ", "Search base: ", "Filter: ",
                     "Control: ", "Search response: "),
                ) + record_errors
                technical_details.extend(technical)
                finding.screenshot_steps.append(ScreenshotStep(
                    "Deleted object access",
                    "\n".join(
                        line for line in context if line.startswith((
                            "Target: ", "Bind: ", "Bind response: ", "Search base: ",
                            "Filter: ", "Control: ",
                            "Search response: ", "Error: ",
                        ))
                    ),
                    table=EvidenceTable(
                        "",
                        ("Object", "sAMAccountName", "Last known parent"),
                        object_rows,
                        display_limit=_SCREENSHOT_LIMIT,
                        omission_note=(
                            f"+{len(object_rows) - _SCREENSHOT_LIMIT} more objects not shown."
                            if len(object_rows) > _SCREENSHOT_LIMIT else ""
                        ),
                    ),
                    highlighted_rows=(0,) if object_rows else (),
                ))
        finding.technical_details = "\n".join(
            f"- **{label}:** {_inline_code(value)}"
            for label, value in technical_details
        )
        findings.append(finding)

    record_findings(findings)

def _anonymous_enumeration_status(result: dict, *, enumerate_users: bool) -> str:
    if result["anonymous_shares"] or result["anonymous_users"]:
        return "Permitted"
    if result["null_auth"] is False:
        return "Disabled"
    if (
        result["anonymous_shares"] is None
        or not result.get("anonymous_shares_complete", True)
        or (
            enumerate_users
            and (
                result["anonymous_users"] is None
                or not result.get("anonymous_users_complete", True)
            )
        )
    ):
        return "Unknown"
    return "Disabled"


def _summarise_smb_systems(finding: Finding, hosts: list[str], dcs: set[str]) -> None:
    finding.affected_assets.extend(sorted(set(hosts)))
    count = len(finding.affected_assets)
    dc_count = sum(host.rstrip(".").casefold() in dcs for host in finding.affected_assets)
    finding.commentary = finding.commentary.format(
        count=count_text(count),
        subject=count_form(count, "system", "systems"),
        dc_summary=(
            f", including {count_text(dc_count)} "
            f"{count_form(dc_count, 'domain controller', 'domain controllers')},"
            if dc_count else ""
        ),
    )
    finding.show_affected_assets = False


def _place_note_before_summary(finding: Finding, note: str) -> None:
    # The summary sentence ends with a colon introducing the evidence table,
    # so the note must precede it rather than separate the two.
    if not note:
        return
    head, marker, tail = finding.commentary.rpartition("During the assessment")
    finding.commentary = f"{head}{note}\n\n{marker}{tail}"


def _anonymous_count(
    count: int | None, null_auth: bool | None, *, complete: bool = True
) -> str:
    if not complete and count is not None:
        return f"Incomplete ({count} observed)"
    if count is not None:
        return str(count)
    return "[green]✓ Denied[/green]" if null_auth is False else "Incomplete"


def _smb_result_value(value: str) -> str:
    return {
        "[green]✓ Enabled[/green]": "Enabled",
        "[red]✗ Enabled[/red]": "Enabled",
        "[red]✗ Disabled[/red]": "Disabled",
        "[green]✓ Disabled[/green]": "Disabled",
        "[yellow]⚠ Unknown[/yellow]": "Unknown",
    }.get(value, "Unknown")


def _smb_configuration_rows(output: str, finding_id: str) -> list[tuple[str, str]]:
    prefixes: tuple[str, ...]
    if finding_id == "SMB-001":
        prefixes = (
            "Target: ", "Method: ", "SMB signing required: ",
            "SMB signing assessment failed: ", "Error: ", "SMB connection close failed: ",
        )
    else:
        prefixes = (
            "Target: ", "Method: ", "SMBv1 negotiation: ", "SMBv1 negotiation rejected: ",
            "SMBv1 negotiation reset: ", "SMBv1 negotiation inconclusive: ",
            "SMBv1 connection close failed: ", "Error: ",
        )
    return _lines_with_prefixes(output, prefixes)


def _anonymous_smb_rows(output: str) -> tuple[list[tuple[str, str]], tuple[int, ...]]:
    lines = output.splitlines()
    rows = []
    highlighted = []
    for prefix in ("Target: ", "Session: "):
        rows.extend(_lines_with_prefixes(output, (prefix,)))
    index = 0
    while index < len(lines):
        if not lines[index].startswith("Method: "):
            index += 1
            continue
        method = lines[index][len("Method: "):]
        index += 1
        section = None
        names = []
        section_results = []
        while index < len(lines) and not lines[index].startswith("Method: "):
            line = lines[index]
            if line in {"Shares:", "Users:"}:
                section = line[:-1]
            elif line.startswith("  ") and section:
                names.append(line.strip())
            elif line.startswith(("Result: ", "Error: ")):
                section_results.append(line)
            index += 1
        value = _shown_values(names, "entries") if names else "No entries returned"
        if section_results:
            value += "\n" + "\n".join(section_results)
        rows.append((method, value))
        if names:
            highlighted.append(len(rows) - 1)
    return rows, tuple(highlighted)


def _writable_share_rows(output: str) -> list[tuple[str, str]]:
    rows = []
    for line in output.splitlines():
        if line.startswith("Share: ") and "permissions:" in line:
            name, _, permissions = line[len("Share: "):].partition("; permissions:")
            if "WRITE" in permissions:
                rows.append((name, permissions.strip()))
        elif line.startswith("Error: "):
            rows.append(("Error", line[len("Error: "):]))
    return rows


def _bounded_writable_share_rows(
    rows: list[tuple[str, str]],
) -> tuple[list[tuple[str, str]], list[str]]:
    shares = [row for row in rows if row[0] != "Error"]
    errors = [row for row in rows if row[0] == "Error"]
    share_limit = 2 if errors else _SCREENSHOT_LIMIT - 1
    displayed = shares[:share_limit]
    omissions = []
    if len(shares) > len(displayed):
        omitted = len(shares) - len(displayed)
        displayed.append((f"+{omitted} more shares", "not shown"))
        omissions.append(f"+{omitted} more shares not shown")
    if errors:
        displayed.append(errors[0])
        if len(errors) > 1:
            omitted = len(errors) - 1
            displayed.append((f"+{omitted} more errors", "not shown"))
            omissions.append(f"+{omitted} more errors not shown")
    return displayed, omissions


def _asrep_evidence_rows(finding: Finding, output: str) -> list[tuple[str, str]]:
    accounts = (
        {row[0].casefold() for row in finding.evidence_table.rows if row}
        if finding.evidence_table is not None else set()
    )
    rows = []
    for line in output.splitlines():
        principal = line.partition(":")[0]
        account = principal.rsplit("$", 1)[-1].partition("@")[0]
        if not account or (finding.id == "ASREP-002" and account.casefold() not in accounts):
            continue
        rows.append((principal.rsplit("$", 1)[-1], "[REDACTED]"))
    return rows


def _smb_system_lists(finding: Finding, dcs: set[str]) -> None:
    for label, is_dc in (("Domain controllers:", True), ("Hosts:", False)):
        hosts = [
            host for host in finding.affected_assets
            if (host.rstrip(".").casefold() in dcs) == is_dc
        ]
        if not hosts:
            continue
        table = EvidenceTable(label, ("Host",), [(host,) for host in hosts])
        if finding.evidence_table is None:
            finding.evidence_table = table
        else:
            finding.additional_evidence_tables.append(table)


def _anonymous_smb_list(results: list[dict]) -> EvidenceTable:
    rows = []
    for result in sorted(results, key=lambda item: item["host"].casefold()):
        counts = []
        for key, singular, plural in (
            ("anonymous_users", "user", "users"),
            ("anonymous_shares", "share", "shares"),
        ):
            count = result[key]
            if count:
                complete = result.get(f"{key}_complete", True)
                counts.append(
                    f"{count} {count_form(count, singular, plural)}"
                    + (" (incomplete)" if not complete else "")
                )
        rows.append((f"{result['host']} ({', '.join(counts)})",))
    user_counts = {result["anonymous_users"] for result in results}
    if (
        len(user_counts) == 1
        and all(result["anonymous_users"] and not result["anonymous_shares"] for result in results)
        and all(result.get("anonymous_users_complete", True) for result in results)
    ):
        count = results[0]["anonymous_users"]
        introduction = (
            f"A total of {count_text(count)} {count_form(count, 'user', 'users')} "
            f"{count_form(count, 'was', 'were')} enumerated on each of the following assets "
            "via SMB sessions "
            "established with empty credentials:"
        )
    else:
        introduction = (
            "The following assets allowed enumeration of user accounts or share names via SMB "
            "sessions established with empty credentials (counts are per asset):"
        )
    return EvidenceTable(
        introduction,
        ("Host",),
        rows,
    )


def _check_share_access(
    hosts: list[str], dc_ip: str, username: str, password: str, domain: str = "",
) -> list[tuple[str, list[ShareAccess], list[str]]]:
    targets = unique_hosts(hosts)

    def check(host: str) -> tuple[tuple[list[ShareAccess], list[str]], list[CheckEvidence]]:
        with capture_check_evidence() as records:
            result = smb_share_access_check(host, dc_ip, username, password, domain)
        return result, records

    checked = parallel_items(
        targets, "SMB share-access hosts", check,
    )
    for _, records in checked:
        append_captured_evidence(records)
    return [(host, *result) for host, (result, _) in zip(targets, checked, strict=True)]


def run_smb_checks(
    std_pass: str | None = None,
) -> str | None:
    """
    Execute SMB security checks against discovered hosts.

    This check evaluates SMB signing, SMBv1, anonymous enumeration, and
    Standard User read and write access to shares across discovered systems.

    Findings are intended to identify legacy SMB configurations and systems 
    vulnerable to common relay or downgrade attacks.

    Args:
        std_pass:
            Previously validated Standard User password, if already available.

    Returns:
        The password used for SMB checks, or None if authentication was not
        needed.
    """

    session_data = require_session()
    require_collected_data(
        session_data, "domain_computers_exported", "Domain computer"
    )

    findings = []

    smb_signing_disabled = []
    smbv1_enabled = []
    anonymous_enumeration = []

    unknown_hosts = []
    anonymous_failed_hosts = []

    hosts, no_dns_hosts, dns_errors = filter_hosts_without_dns(
        load_domain_computers(), session_data["dc_ip"], session_data.get("domain", "")
    )
    for host, error in dns_errors:
        record_incomplete("SMB DNS lookup", host, error, notify=False)
    if no_dns_hosts:
        count = len(no_dns_hosts)
        console.print()
        print_info(
            f"Skipped {count} {count_form(count, 'host', 'hosts')} "
            "without A or AAAA DNS records."
        )
    dcs = {dc.rstrip(".").casefold() for dc in load_dc_hostnames()}
    targets = unique_hosts(hosts)
    dc_targets = [host for host in targets if host.rstrip(".").casefold() in dcs]
    host_targets = [host for host in targets if host.rstrip(".").casefold() not in dcs]

    def check_host(host: str) -> tuple[str, dict | None, str | None, list[CheckEvidence]]:
        with capture_check_evidence() as captured:
            try:
                result = smb_configuration_check(
                    host,
                    session_data["dc_ip"],
                    enumerate_users=host.rstrip(".").casefold() in dcs,
                    domain=session_data.get("domain", ""),
                )
            except CheckExecutionError as exc:
                return host, None, str(exc), captured
            return host, result, None, captured

    def check_configuration_batch(
        batch: list[str], label: str
    ) -> tuple[list[dict], list[CheckEvidence]]:
        if not batch:
            return [], []
        batch_results = []
        with (
            capture_check_evidence() as evidence,
            progress(f"Checking SMB configuration for {label}..."),
        ):
            checked = parallel_items(batch, f"SMB configuration {label}", check_host)
        for host, result, error, captured in checked:
            evidence.extend(captured)
            if error is not None:
                record_incomplete("SMB configuration", host, error, notify=False)
                unknown_hosts.append(host)
                continue
            if result is None:
                raise RuntimeError(f"No SMB configuration result for {host}")
            for reason in result.get("configuration_incomplete", []):
                record_incomplete("SMB configuration", host, reason, notify=False)
                unknown_hosts.append(host)
            for reason in result["anonymous_incomplete"]:
                record_incomplete("SMB anonymous enumeration", host, reason, notify=False)

            unknown = [
                label
                for value, label in (
                    (result["signing"] == "[yellow]⚠ Unknown[/yellow]", "signing"),
                    (result["smbv1"] == "[yellow]⚠ Unknown[/yellow]", "SMBv1"),
                    (
                        result["null_auth"] is None
                        and not result.get("guest_auth", False)
                        and not result.get("empty_auth", False),
                        "anonymous access",
                    ),
                )
                if value
            ]
            if unknown:
                unknown_hosts.append(result["host"])
                record_incomplete(
                    "SMB configuration", host, f"Unknown: {', '.join(unknown)}",
                    notify=False,
                )
            is_dc = host.rstrip(".").casefold() in dcs
            if (
                result["null_auth"] or result.get("guest_auth", False)
                or result.get("empty_auth", False)
            ) and (
                result["anonymous_incomplete"]
                or result["anonymous_shares"] is None
                or (
                    is_dc
                    and not result.get(
                        "anonymous_users_complete", result["anonymous_users"] is not None
                    )
                )
            ):
                anonymous_failed_hosts.append(result["host"])

            batch_results.append(result)
        return batch_results, evidence

    if dc_targets:
        console.print()
    dc_results, dc_evidence = check_configuration_batch(dc_targets, "Domain Controllers")

    print_section("SMB Checks - Domain Controllers")

    dc_table = Table()

    dc_table.add_column("Host", style="cyan")
    dc_table.add_column("Signing", style="green")
    dc_table.add_column("SMBv1", style="green")
    dc_table.add_column("Anonymous Enumeration")
    show_shares = any(result["anonymous_shares"] for result in dc_results)
    show_users = any(result["anonymous_users"] for result in dc_results)
    if show_shares:
        dc_table.add_column("Anon Shares (count)", style="yellow")
    if show_users:
        dc_table.add_column("Anon Users (count)", style="yellow")

    for result in dc_results:
        status = _anonymous_enumeration_status(result, enumerate_users=True)
        row = [
            result["host"],
            result["signing"],
            result["smbv1"],
            {
                "Permitted": "[red]✗ Permitted[/red]",
                "Disabled": "[green]✓ Disabled[/green]",
                "Unknown": "[yellow]⚠ Unknown[/yellow]",
            }[status],
        ]
        if show_shares:
            row.append(_anonymous_count(
                result["anonymous_shares"], result["null_auth"],
                complete=result.get("anonymous_shares_complete", True),
            ))
        if show_users:
            row.append(_anonymous_count(
                result["anonymous_users"],
                result["null_auth"],
                complete=result.get("anonymous_users_complete", True),
            ))
        dc_table.add_row(*row)

    console.print(dc_table)
    dc_evidence_shown = _show_anonymous_evidence(
        dc_evidence,
        [
            result for result in dc_results
            if result["anonymous_shares"] or result["anonymous_users"]
        ],
        "smb",
    )

    if host_targets:
        console.print()
    host_results, host_evidence = check_configuration_batch(host_targets, "hosts")

    print_section("SMB Checks - Hosts")

    host_table = Table()

    host_table.add_column("Check", style="cyan")
    host_table.add_column("Enabled", justify="right")
    host_table.add_column("Disabled", justify="right")
    host_table.add_column("Unknown", justify="right")
    statuses = [
        _anonymous_enumeration_status(result, enumerate_users=False)
        for result in host_results
    ]

    for label, key in (("SMB Signing", "signing"), ("SMBv1", "smbv1")):
        enabled_status = "[green]✓ Enabled[/green]" if key == "signing" else "[red]✗ Enabled[/red]"
        disabled_status = (
            "[red]✗ Disabled[/red]" if key == "signing" else "[green]✓ Disabled[/green]"
        )
        enabled = sum(result[key] == enabled_status for result in host_results)
        disabled = sum(result[key] == disabled_status for result in host_results)
        row = [label, str(enabled), str(disabled), str(len(host_targets) - enabled - disabled)]
        host_table.add_row(*row)

    permitted = statuses.count("Permitted")
    disabled = statuses.count("Disabled")
    row = [
        "Anonymous Enumeration", str(permitted), str(disabled),
        str(len(host_targets) - permitted - disabled),
    ]
    host_table.add_row(*row)

    console.print(host_table)
    if unknown_hosts:
        count = len({host.casefold() for host in unknown_hosts})
        print_warning(
            "SMB configuration could not be fully assessed on "
            f"{count} {count_form(count, 'host', 'hosts')} because one or more SMB checks "
            "returned unknown or incomplete results. "
            "See the HTML report for details."
        )

    if anonymous_failed_hosts:
        count = len({host.casefold() for host in anonymous_failed_hosts})
        print_warning(
            "SMB anonymous enumeration could not be completed on "
            f"{count} {count_form(count, 'host', 'hosts')}. "
            "See the HTML report for details."
        )

    if not dc_evidence_shown:
        _show_anonymous_evidence(
            host_evidence,
            [
                result for result in host_results
                if result["anonymous_shares"] or result["anonymous_users"]
            ],
            "smb",
        )
    if hosts:
        console.print()

    for result in dc_results + host_results:
        if result["signing"] == "[red]✗ Disabled[/red]":
            smb_signing_disabled.append(result["host"])
        if result["smbv1"] == "[red]✗ Enabled[/red]":
            smbv1_enabled.append(result["host"])
        if result["anonymous_shares"] or result["anonymous_users"]:
            anonymous_enumeration.append(result)

    host_result_by_name = {
        result["host"].rstrip(".").casefold(): result for result in host_results
    }
    host_detail_table = Table()
    host_detail_table.add_column("Host", style="cyan")
    host_detail_table.add_column("SMB Signing")
    host_detail_table.add_column("SMBv1")
    for host in host_targets:
        result = host_result_by_name.get(host.rstrip(".").casefold())
        host_detail_table.add_row(
            host,
            _smb_result_value(result["signing"]) if result else "Unknown",
            _smb_result_value(result["smbv1"]) if result else "Unknown",
        )
    print_section("SMB Host Details")
    console.print(host_detail_table)

    host_target_names = {host.rstrip(".").casefold() for host in host_targets}
    unknown_host_count = len({
        host.rstrip(".").casefold() for host in unknown_hosts
        if host.rstrip(".").casefold() in host_target_names
    })
    assessment_note = ""
    if unknown_host_count:
        assessment_note = (
            f"A total of {count_text(unknown_host_count)} "
            f"{count_form(unknown_host_count, 'host', 'hosts')} could not be fully assessed "
            "because one or more SMB checks returned unknown or incomplete results."
        )

    share_access_results = []
    share_failed_hosts = []
    share_evidence: list[CheckEvidence] = []
    standard_user = session_data.get("standard_user", "")
    share_checks_run = False
    if hosts:
        if standard_user:
            if std_pass is None:
                try:
                    console.print()
                    std_pass = authenticate_standard_user(trailing_blank=False)
                    console.print()
                except CheckExecutionError as exc:
                    record_incomplete("SMB share access", "all hosts", str(exc))
            if std_pass is not None:
                share_checks_run = True

            if share_checks_run:
                with capture_check_evidence() as share_evidence, progress(
                    "Checking SMB share access..."
                ):

                    for host, shares, errors in _check_share_access(
                        hosts,
                        session_data["dc_ip"],
                        standard_user,
                        std_pass,
                        session_data.get("domain", ""),
                    ):
                        if errors:
                            share_failed_hosts.append(host)
                            for error in errors:
                                record_incomplete("SMB share access", host, error, notify=False)

                        if shares:
                            share_access_results.append({
                                "host": host,
                                "shares": shares,
                            })
        else:
            record_incomplete(
                "SMB share access", "all hosts",
                "No Standard User is configured for this session",
            )

    print_section("SMB Checks - Share Access")

    share_table = Table()
    share_table.add_column("Host", style="cyan")
    share_table.add_column("Shares", style="yellow")
    share_table.add_column("Permissions", style="yellow")

    writable_shares = [
        (result["host"], share)
        for result in share_access_results
        for share in result["shares"]
        if any(permission.startswith("WRITE") for permission in share["permissions"])
    ]
    displayed_shares = False
    for result in share_access_results:
        grouped: dict[tuple[str, ...], list[str]] = {}
        for share in result["shares"]:
            if (
                share["name"].casefold() in {"ipc$", "print$"}
                and share["permissions"] == ("READ",)
            ):
                continue
            grouped.setdefault(share["permissions"], []).append(share["name"])

        for index, (permissions, names) in enumerate(grouped.items()):
            displayed_shares = True
            share_table.add_row(
                result["host"] if index == 0 else "",
                Text(", ".join(names)),
                ", ".join(permissions),
            )

    console.print(share_table)
    if share_checks_run:
        if not displayed_shares and not share_failed_hosts:
            print_info("No reportable SMB shares found for the Standard User.")
        print_info(
            "Read-only IPC$ and print$ shares are omitted; writable entries remain visible."
        )

    if share_failed_hosts:
        count = len({host.casefold() for host in share_failed_hosts})
        print_warning(
            "SMB share-access checks could not be completed on "
            f"{count} {count_form(count, 'host', 'hosts')}. "
            "See the HTML report for details."
        )

    (get_artefacts_dir() / "findings-smb-unknown-hosts.txt").write_text(
        "\n".join(sorted(unknown_hosts)) + ("\n" if unknown_hosts else ""),
        encoding="utf-8",
    )

    if smb_signing_disabled:

        finding = load_finding("smb", "SMB-001")
        _summarise_smb_systems(finding, smb_signing_disabled, dcs)
        _smb_system_lists(finding, dcs)
        finding.evidence_in_commentary = True
        _place_note_before_summary(finding, assessment_note)
        findings.append(finding)

    if smbv1_enabled:

        finding = load_finding("smb", "SMB-002")
        _summarise_smb_systems(finding, smbv1_enabled, dcs)
        _smb_system_lists(finding, dcs)
        finding.evidence_in_commentary = True
        _place_note_before_summary(finding, assessment_note)
        findings.append(finding)

    if anonymous_enumeration:

        finding = load_finding("smb", "SMB-003")
        observed_shares = any(result["anonymous_shares"] for result in anonymous_enumeration)
        observed_users = any(result["anonymous_users"] for result in anonymous_enumeration)
        if observed_shares and observed_users:
            enumerated_information = "share names and user account information"
        elif observed_shares:
            enumerated_information = "share names"
        else:
            enumerated_information = "user account information"
        count = len(anonymous_enumeration)
        guest_sessions = any(result.get("guest_auth", False) for result in anonymous_enumeration)
        null_sessions = any(result.get("null_auth") is True for result in anonymous_enumeration)
        unverified_sessions = any(
            result.get("empty_auth", False)
            and result.get("null_auth") is None
            and not result.get("guest_auth", False)
            for result in anonymous_enumeration
        )
        if unverified_sessions:
            session_description = count_form(
                count, "an SMB session", "SMB sessions"
            ) + " established with empty credentials"
        elif guest_sessions and null_sessions:
            session_description = "anonymous and Guest-mapped SMB sessions"
        elif guest_sessions:
            session_description = count_form(
                count, "a Guest-mapped SMB session", "Guest-mapped SMB sessions"
            ) + " established with empty credentials"
        else:
            session_description = count_form(count, "an SMB null session", "SMB null sessions")
        all_dcs = all(
            result["host"].rstrip(".").casefold() in dcs
            for result in anonymous_enumeration
        )
        subject = (
            count_form(count, "domain controller", "domain controllers")
            if all_dcs else count_form(count, "system", "systems")
        )
        finding.commentary = finding.commentary.format(
            enumerated_information=enumerated_information,
            session_description=session_description,
            scope_preposition="across" if observed_shares and observed_users else "on",
            count=count_text(count),
            subject=subject,
            share_access_caveat=(
                " Enumerating share names does not by itself demonstrate access to "
                "share contents." if observed_shares
                else " No share names were observed on the affected systems."
            ),
        )
        finding.show_affected_assets = False
        finding.evidence_table = _anonymous_smb_list(anonymous_enumeration)
        finding.evidence_in_commentary = True
        finding.commentary_note = assessment_note

        for result in anonymous_enumeration:
            finding.affected_assets.append(result["host"])

        finding.affected_assets = sorted(set(finding.affected_assets))
        findings.append(finding)

    if writable_shares:

        finding = load_finding("smb", "SMB-004")
        finding.commentary = finding.commentary.format(
            share_description=count_form(
                len(writable_shares),
                "one Server Message Block (SMB) share",
                "multiple Server Message Block (SMB) shares",
            )
        )
        finding.show_affected_assets = False
        grouped_shares: dict[tuple[str, frozenset[str]], list[ShareAccess]] = {}
        for host, share in writable_shares:
            grouped_shares.setdefault((host, frozenset(share["permissions"])), []).append(share)
        finding.evidence_table = EvidenceTable(
            introduction=(
                "The following shares had write-related permissions reported "
                f"for Standard User `{standard_user}`:"
            ),
            columns=("Hostname or IP address", "Share(s)", "Permissions"),
            rows=[
                (
                    host,
                    ", ".join(share["name"] for share in shares),
                    ", ".join(shares[0]["permissions"]),
                )
                for (host, _permissions), shares in grouped_shares.items()
            ],
        )
        finding.evidence_in_commentary = True
        if assessment_note:
            finding.commentary_note = "\n\n".join(filter(
                None, (finding.commentary_note, assessment_note)
            ))

        for host, share in writable_shares:
            finding.affected_assets.append(host)

        finding.affected_assets = sorted(set(finding.affected_assets))
        findings.append(finding)

    config_evidence = dc_evidence + host_evidence
    screenshot_labels = {
        "SMB-001": "SMB signing was not enforced",
        "SMB-002": "SMBv1 was enabled",
        "SMB-003": "Anonymous SMB enumeration was permitted",
        "SMB-004": "SMB shares were writable by the Standard User",
    }
    for finding in findings:
        if finding.id in {"SMB-001", "SMB-002"}:
            records = config_evidence
            record_names = {f"smb-{host}" for host in finding.affected_assets}
        elif finding.id == "SMB-003":
            records = config_evidence
            record_names = {
                f"smb-anonymous-enumeration-{host}" for host in finding.affected_assets
            }
        elif finding.id == "SMB-004":
            records = share_evidence
            record_names = {f"smb-share-access-{host}" for host in finding.affected_assets}
        else:
            continue
        matching = [record for record in records if record.name in record_names]
        if finding.id == "SMB-004":
            technical_details = []
            dc_matches = [
                record for record in matching
                if record.name.removeprefix("smb-share-access-").rstrip(".").casefold() in dcs
            ]
            host_matches = [
                record for record in matching
                if record.name.removeprefix("smb-share-access-").rstrip(".").casefold() not in dcs
            ]
            for group, noun in ((dc_matches, "DCs"), (host_matches, "hosts")):
                if not group:
                    continue
                record = group[0]
                rows, omissions = _bounded_writable_share_rows(
                    _writable_share_rows(record.stdout)
                )
                omission_note = list(omissions)
                if len(group) > 1:
                    omission_note.append(f"+{len(group) - 1} more {noun}.")
                finding.screenshot_steps.append(_screenshot_table(
                    "",
                    ("Share", "Reported permissions"),
                    rows,
                    output="\n".join(
                        line for line in record.stdout.splitlines()
                        if line.startswith(("Target: ", "Method: "))
                    ),
                    omission_note="; ".join(omission_note),
                ))
                details = _lines_with_prefixes(
                    record.stdout, ("Target: ", "Method: ")
                ) + [
                    ("Share", f"{share}; permissions: {permissions}")
                    for share, permissions in rows
                    if share != "Error" and not share.startswith("+")
                ] + [
                    ("Error", message) for label, message in rows if label == "Error"
                ]
                details.extend(
                    ("Additional evidence", omission)
                    for omission in omissions
                )
                if len(group) > 1:
                    details.append((f"Additional affected {noun}", str(len(group) - 1)))
                technical_details.extend(details)
            finding.technical_details = "\n".join(
                f"- **{label}:** {_inline_code(value)}" for label, value in technical_details
            )
        else:
            for record in matching[:1]:
                if finding.id == "SMB-003":
                    rows, highlighted = _anonymous_smb_rows(record.stdout)
                    finding.screenshot_steps.append(_screenshot_table(
                        "",
                        ("Probe", "Observed result"),
                        rows,
                        highlighted_rows=highlighted,
                        omission_note=(
                            f"+{len(matching) - 1} more hosts."
                            if len(matching) > 1 else ""
                        ),
                    ))
                    details = rows
                else:
                    rows = _smb_configuration_rows(record.stdout, finding.id)
                    finding.screenshot_steps.append(_screenshot_table(
                        "",
                        ("Probe", "Observed result"),
                        rows,
                        highlighted_rows=tuple(
                            index for index, (label, value) in enumerate(rows)
                            if (
                                (finding.id == "SMB-001" and label == "SMB signing required")
                                or (finding.id == "SMB-002" and label == "SMBv1 negotiation")
                            ) and value.casefold() in {"no", "accepted"}
                        ),
                        omission_note=(
                            f"+{len(matching) - 1} more hosts."
                            if len(matching) > 1 else ""
                        ),
                    ))
                    details = rows
                if len(matching) > 1:
                    details.append(("Additional affected hosts", str(len(matching) - 1)))
                finding.technical_details = "\n".join(
                    f"- **{label}:** {_inline_code(value)}" for label, value in details
                )
        if finding.screenshot_steps:
            affected_dcs = any(
                host.rstrip(".").casefold() in dcs for host in finding.affected_assets
            )
            affected_hosts = any(
                host.rstrip(".").casefold() not in dcs for host in finding.affected_assets
            )
            label = screenshot_labels[finding.id]
            if affected_dcs and affected_hosts:
                label += (
                    " for both domain controllers and hosts"
                    if finding.id in {"SMB-001", "SMB-002"}
                    else " on both domain controllers and hosts"
                )
            finding.screenshot_steps[0].title = label
    record_findings(findings)

    return std_pass

def run_asreproast_checks(
    std_pass: str | None = None,
) -> str | None:
    """
    Execute AS-REP roasting checks and correlate matches with privileged groups.

    AS-REP enumeration remains unauthenticated. Standard User credentials are
    requested only when matching accounts need to be checked for privileged
    group membership.
    """

    session_data = require_session()
    require_collected_data(session_data, "domain_users_exported", "Domain user")

    print_section("AS-REP Roasting")

    with capture_check_evidence() as asrep_evidence, progress(
        "Checking for AS-REP roastable accounts..."
    ):

        asrep_results, findings = (
            asreproast_check(
                session_data["dc_ip"],
                session_data["domain"],
            )
        )

    for finding in findings:
        for record in asrep_evidence:
            if record.name != "asreproast-hashes":
                continue
            rows = _asrep_evidence_rows(finding, record.stdout)
            finding.screenshot_steps.append(_screenshot_table(
                "AS-REP responses",
                ("Account principal", "Captured response"),
                rows,
                output="Captured AS-REP responses; response values are redacted.",
            ))
            finding.technical_details = "\n".join(
                f"- **Account principal:** {_inline_code(account)}\n"
                f"  **Captured response:** {_inline_code(response)}"
                for account, response in rows[:_SCREENSHOT_LIMIT]
            )
            if len(rows) > _SCREENSHOT_LIMIT:
                finding.technical_details += (
                    f"\n- **Additional accounts:** "
                    f"{_inline_code(str(len(rows) - _SCREENSHOT_LIMIT) + ' not shown')}"
                )
    record_findings(findings)
    groups: dict[str, list[str]] | None = {}
    if asrep_results["accounts"]:
        try:
            if std_pass is None:
                console.print()
                std_pass = authenticate_standard_user()

            with progress(
                "Checking AS-REP roastable accounts for privileged group "
                "membership..."
            ):
                groups, privileged_findings = (
                    asreproast_privileged_check(
                        session_data["dc_ip"],
                        asrep_results["accounts"],
                        session_data["standard_user"],
                        std_pass,
                    )
                )
            for finding in privileged_findings:
                for record in asrep_evidence:
                    if record.name != "asreproast-hashes":
                        continue
                    rows = _asrep_evidence_rows(finding, record.stdout)
                    finding.screenshot_steps.append(_screenshot_table(
                        "AS-REP responses",
                        ("Account principal", "Captured response"),
                        rows,
                        output="Captured AS-REP responses; response values are redacted.",
                    ))
                    finding.technical_details = "\n".join(
                        f"- **Account principal:** {_inline_code(account)}\n"
                        f"  **Captured response:** {_inline_code(response)}"
                        for account, response in rows[:_SCREENSHOT_LIMIT]
                    )
                    if len(rows) > _SCREENSHOT_LIMIT:
                        finding.technical_details += (
                            f"\n- **Additional accounts:** "
                            f"{_inline_code(str(len(rows) - _SCREENSHOT_LIMIT) + ' not shown')}"
                        )
            record_findings(privileged_findings)
        except CheckExecutionError as exc:
            record_incomplete("AS-REP privileged membership", "", str(exc))
            groups = None

    console.print(account_group_table(asrep_results["accounts"], groups))

    return std_pass
