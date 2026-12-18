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
    format_check_evidence,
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
from ad_kit.core.evidence_view import (
    cap_listing,
    omit_denied_smb_enumeration,
    redact_roast_hashes,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import CommentaryExcerpt, EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.findings import load_finding, load_finding_definition
from ad_kit.core.util import (
    count_form,
    count_text,
    escape_evidence_value,
    ensure_assessment_session,
    get_artefacts_dir,
    parallel_items,
    progress,
    require_collected_data,
    require_session,
    track_items,
    unique_hosts,
)
from ad_kit.reporting.results import record_findings, record_incomplete

from .credentials import authenticate_standard_user, standard_user_available

_SCREENSHOT_LIMIT = 5


def _inline_code(value: str) -> str:
    value = value.replace("\r", " ").replace("\n", " ")
    fence = "`" * (max((len(match) for match in re.findall(r"`+", value)), default=0) + 1)
    padding = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{padding}{value}{padding}{fence}"


def _lines_with_prefixes(output: str, prefixes: tuple[str, ...]) -> list[tuple[str, str]]:
    details = []
    for line in output.splitlines():
        for prefix in prefixes:
            if line.startswith(prefix):
                details.append((prefix.rstrip(": "), line[len(prefix):].strip()))
                break
    return details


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


def _ldap_bind_summary(response: str) -> str:
    value = response.strip()
    if value.casefold() in {"bind succeeded", "accepted", "success"}:
        return "Accepted"
    code = re.search(r"\bdata\s+([0-9a-f]+)\b", value, re.IGNORECASE)
    if code:
        return f"Rejected (data {code.group(1).lower()})"
    if value.casefold() in {"invalid credentials", "invalidcredentials"}:
        return "Rejected (invalid credentials)"
    if value.startswith("LDAPSessionError:"):
        return "LDAP error (details retained)"
    return escape_evidence_value(value)


def _ldap_channel_binding_table(
    hosts: list[str], records: list[CheckEvidence],
) -> EvidenceTable:
    probes: dict[str, dict[str, str]] = {}
    for record in records:
        target = next(
            (line.removeprefix("Target: ").strip() for line in record.stdout.splitlines()
             if line.startswith("Target: ")),
            None,
        )
        if target is None:
            continue
        probe = probes.setdefault(target.rstrip(".").casefold(), {
            "without_cbt": "Not recorded",
            "invalid_cbt": "Not recorded",
            "assessment": "Unknown",
        })
        current_probe = None
        for line in record.stdout.splitlines():
            if line.startswith("Channel binding:"):
                current_probe = (
                    "invalid_cbt" if "invalid CBT" in line else
                    "without_cbt" if "no CBT" in line else None
                )
            elif line.startswith("Response:") and current_probe:
                probe[current_probe] = _ldap_bind_summary(line.removeprefix("Response:"))
                current_probe = None
            elif line.startswith("Channel binding result:"):
                result = line.removeprefix("Channel binding result:").strip()
                probe["assessment"] = {
                    "Never": "Not enforced (inferred)",
                    "Not Enforced": "Not enforced (inferred)",
                    "Always": "Enforced",
                }.get(result, result)

    return EvidenceTable(
        "The LDAP channel-binding probe results for the affected DCs were:",
        ("DC", "Bind without CBT", "Bind with invalid CBT", "Assessment"),
        [
            (
                escape_evidence_value(host),
                *(
                    probes.get(host.rstrip(".").casefold(), {}).get(key, "Not recorded")
                    for key in ("without_cbt", "invalid_cbt", "assessment")
                ),
            )
            for host in hosts
        ],
    )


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
        finding.commentary_note_after_evidence = True
        finding.evidence_table = (
            _ldap_channel_binding_table(finding.affected_assets, evidence)
            if finding.id == "LDAP-002"
            else EvidenceTable(
                "The following DCs were affected:",
                ("Domain Controller",),
                [(host,) for host in finding.affected_assets],
            )
        )
        finding.show_affected_assets = False
        finding.evidence_in_commentary = True
        prefix = "ldap-anonymous-users-" if finding.id == "LDAP-003" else "ldap-"
        names = {f"{prefix}{host}" for host in finding.affected_assets}
        matching = [record for record in evidence if record.name in names]
        if finding.id == "LDAP-002":
            finding.screenshot_steps.append(ScreenshotStep(
                finding.title, table=finding.evidence_table,
            ))
            for record in matching:
                if record.stderr.strip():
                    finding.commentary_note = (
                        finding.commentary_note.rstrip()
                        + f"\n\nCaptured probe error: {_inline_code(record.stderr.strip())}"
                    )
            continue
        if matching:
            record = matching[0]
            lines = record.stdout.splitlines()
            extra_dcs = len(finding.affected_assets) - 1
            if finding.id == "LDAP-003":
                excerpt = cap_listing(record.stdout, limit=_SCREENSHOT_LIMIT)
                highlights = (
                    r"^Bind response: (?P<hl>success)$",
                    r"^Search response: (?P<hl>success; \d+ user entries returned)$",
                    r"^  (?P<hl>(?!\(\+\d+ more\)$).+)$",
                )
            else:
                channel_start = next(
                    (
                        index for index, line in enumerate(lines)
                        if line.startswith("Channel binding")
                    ),
                    len(lines),
                )
                if finding.id == "LDAP-001":
                    excerpt = "\n".join(lines[:channel_start])
                    highlights = (r"^Response: (?P<hl>bind succeeded)$",)
                else:
                    excerpt = "\n".join([
                        *(line for line in lines[:channel_start] if line.startswith("Target: ")),
                        *lines[channel_start:],
                    ])
                    highlights = (
                        r"^Channel binding result: (?P<hl>Never|Not Enforced)$",
                    )
            output = format_check_evidence(record, excerpt)
            if extra_dcs > 0:
                output += (
                    f"\n(+{extra_dcs} more affected {count_form(extra_dcs, 'DC', 'DCs')})"
                )
            finding.screenshot_steps.append(
                ScreenshotStep(finding.title, output, highlights=highlights)
            )
            finding.commentary_excerpts.append(CommentaryExcerpt(
                "A sample of the captured LDAP probe results was:",
                output,
                "text",
            ))
            if record.stderr.strip():
                finding.commentary_note = (
                    finding.commentary_note.rstrip()
                    + f"\n\nCaptured probe error: {_inline_code(record.stderr.strip())}"
                )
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
        observations = [
            f"{count_text(result['deleted_objects'])} deleted "
            f"{count_form(result['deleted_objects'], 'object', 'objects')} "
            f"from the {_inline_code(result['dc_hostname'])} DC"
            for result in accessible_objects
        ]
        if len(accessible_objects) == 1:
            result = accessible_objects[0]
            dc_summary = (
                f"The {_inline_code(result['dc_hostname'])} DC returned "
                f"{count_text(result['deleted_objects'])} deleted "
                f"{count_form(result['deleted_objects'], 'object', 'objects')}."
            )
        else:
            dc_summary = (
                "The queries returned " + ", ".join(observations[:-1])
                + " and " + observations[-1] + "."
            )
        finding.commentary = finding.commentary.format(
            operator=_inline_code(standard_user), dc_summary=dc_summary,
        )
        finding.evidence_table = EvidenceTable(
            "The following DCs returned deleted objects:",
            ("Domain Controller", "Deleted Objects"),
            [(result["dc_hostname"], str(result["deleted_objects"]))
             for result in accessible_objects],
        )
        finding.evidence_in_commentary = True
        finding.show_evidence = False
        finding.commentary_note_after_evidence = True
        finding.show_affected_assets = False
        finding.affected_assets = sorted({result["dc_hostname"] for result in accessible_objects})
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
                lines = [
                    f"Target DC: {escape_evidence_value(result['dc_hostname'])}",
                    "Source: authenticated LDAP deleted-object search",
                    f"Deleted objects returned: {result['deleted_objects']}",
                ]
                for object_dn, account_name, parent in object_rows[:_SCREENSHOT_LIMIT]:
                    lines.extend((
                        "", f"Object: {escape_evidence_value(object_dn)}",
                        f"  sAMAccountName: {escape_evidence_value(account_name)}",
                        f"  Last known parent: {escape_evidence_value(parent)}",
                    ))
                if len(object_rows) > _SCREENSHOT_LIMIT:
                    lines.append(
                        f"(+{len(object_rows) - _SCREENSHOT_LIMIT} more deleted objects)"
                    )
                lines.extend(f"{label}: {value}" for label, value in record_errors)
                screenshot_output = format_check_evidence(record, "\n".join(lines))
                if std_pass:
                    screenshot_output = screenshot_output.replace(std_pass, "[REDACTED]")
                finding.screenshot_steps.append(ScreenshotStep(
                    "Deleted object access",
                    screenshot_output,
                    highlights=(
                        r"^Deleted objects returned: (?P<hl>\d+)$",
                        r"^  sAMAccountName: (?P<hl>.+)$",
                    ),
                    wide=True,
                ))
                if not finding.commentary_excerpts:
                    finding.commentary_evidence_intro = (
                        "A summary of the captured LDAP results included:"
                    )
                    finding.commentary_excerpts.append(
                        CommentaryExcerpt("", screenshot_output, "text")
                    )
                    finding.show_excerpts_when_evidence_hidden = True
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
        affected_systems=(
            "system" if count == 1 else f"{count_text(count)} systems"
        ),
        dc_summary=(
            f", including {count_text(dc_count)} "
            f"{count_form(dc_count, 'Domain Controller (DC)', 'Domain Controllers (DCs)')},"
            if dc_count else ""
        ),
    )
    finding.show_affected_assets = False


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


def _writable_share_excerpt(output: str) -> str:
    rows, omissions = _bounded_writable_share_rows(_writable_share_rows(output))
    lines = [
        line for line in output.splitlines()
        if line.startswith(("Target: ", "Method: ", "SMB server"))
    ]
    lines.append("")
    lines.extend(
        f"Error: {value}" if name == "Error" else f"Share: {name}; permissions: {value}"
        for name, value in rows if value != "not shown"
    )
    lines.extend(f"({note})" for note in omissions)
    return "\n".join(lines)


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
        if not re.match(r"^\$krb5asrep\$\d+\$", line) or not line.partition(":")[2]:
            continue
        rows.append((principal.rsplit("$", 1)[-1], redact_roast_hashes(line)))
    return rows


def _smb_system_lists(finding: Finding, dcs: set[str]) -> None:
    hosts = sorted(
        finding.affected_assets,
        key=lambda host: (host.rstrip(".").casefold() not in dcs, host.casefold()),
    )
    introduction = (
        "" if finding.id == "SMB-001" else "The following systems were affected:"
    )
    finding.evidence_table = EvidenceTable(introduction, ("Host",), [
        (f"{host} (DC)" if host.rstrip(".").casefold() in dcs else host,)
        for host in hosts
    ])


def _anonymous_smb_list(results: list[dict]) -> EvidenceTable:
    user_counts = {result["anonymous_users"] for result in results}
    uniform_users = (
        len(user_counts) == 1
        and all(result["anonymous_users"] and not result["anonymous_shares"] for result in results)
        and all(result.get("anonymous_users_complete", True) for result in results)
    )
    rows: list[tuple[str, ...]] = []
    for result in sorted(results, key=lambda item: item["host"].casefold()):
        if uniform_users:
            rows.append((result["host"],))
            continue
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
    if uniform_users:
        count = results[0]["anonymous_users"]
        introduction = (
            f"During the assessment, a total of {count_text(count)} "
            f"{count_form(count, 'user', 'users')} "
            f"{count_form(count, 'was', 'were')} enumerated on each of the following assets "
            "via SMB sessions "
            "established with empty credentials:"
        )
    else:
        observed_users = any(result["anonymous_users"] for result in results)
        observed_shares = any(result["anonymous_shares"] for result in results)
        information = (
            "user accounts and share names" if observed_users and observed_shares
            else "user accounts" if observed_users else "share names"
        )
        introduction = (
            "During the assessment, SMB sessions established with empty credentials allowed "
            f"enumeration of {information} on the following assets "
            "(counts are per asset):"
        )
    return EvidenceTable(
        introduction,
        ("Host",),
        rows,
    )


def _consolidate_share_access(
    entries: list[tuple[str, ShareAccess]],
) -> tuple[list[tuple[str, ShareAccess]], dict[str, set[str]]]:
    guids_by_name: dict[str, set[str]] = {}
    for _, share in entries:
        guid, name = share.get("server_guid"), share.get("server_name")
        if guid and name:
            guids_by_name.setdefault(name.rstrip(".").casefold(), set()).add(guid)

    consolidated: list[tuple[str, ShareAccess]] = []
    aliases: dict[str, set[str]] = {}
    hosts: dict[tuple[str, str], str] = {}
    seen: set[tuple[tuple[str, str], str, frozenset[str]]] = set()
    for target, share in entries:
        guid, name = share.get("server_guid"), share.get("server_name")
        if guid and name:
            normalized_name = name.rstrip(".").casefold()
            identity = (guid, normalized_name)
            host = hosts.setdefault(
                identity,
                name if len(guids_by_name[normalized_name]) == 1 else target,
            )
        else:
            identity = ("", target.rstrip(".").casefold())
            host = target
        aliases.setdefault(host, set()).add(target)
        key = (identity, share["name"].casefold(), frozenset(share["permissions"]))
        if key not in seen:
            seen.add(key)
            consolidated.append((host, share))
    return consolidated, aliases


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

    try:
        session_data = require_session()
    except (RuntimeError, ValueError, OSError):
        session_data = ensure_assessment_session()
    if session_data.get("session_source") != "check-fallback":
        require_collected_data(
            session_data, "domain_computers_exported", "Domain computer"
        )
    try:
        hosts = load_domain_computers()
    except (FileNotFoundError, OSError):
        hosts = load_dc_hostnames()

    findings = []

    smb_signing_disabled = []
    smbv1_enabled = []
    anonymous_enumeration = []

    unknown_hosts = []
    anonymous_failed_hosts = []

    hosts, no_dns_hosts, dns_errors = filter_hosts_without_dns(
        hosts, session_data["dc_ip"], session_data.get("domain", "")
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
            if std_pass is None and standard_user_available() is None:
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

    share_entries = [
        (result["host"], share)
        for result in share_access_results
        for share in result["shares"]
    ]
    writable_shares, writable_aliases = _consolidate_share_access([
        (host, share) for host, share in share_entries
        if any(permission.startswith("WRITE") for permission in share["permissions"])
    ])
    consolidated_shares, _ = _consolidate_share_access(share_entries)
    displayed_shares = False
    grouped_access: dict[str, dict[tuple[str, ...], list[str]]] = {}
    for host, share in consolidated_shares:
        if (
            share["name"].casefold() in {"ipc$", "print$"}
            and share["permissions"] == ("READ",)
        ):
            continue
        grouped_access.setdefault(host, {}).setdefault(share["permissions"], []).append(share["name"])
    for host, grouped in grouped_access.items():
        for index, (permissions, names) in enumerate(grouped.items()):
            displayed_shares = True
            share_table.add_row(host if index == 0 else "", Text(", ".join(names)), ", ".join(permissions))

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
        findings.append(finding)

    if smbv1_enabled:

        finding = load_finding("smb", "SMB-002")
        _summarise_smb_systems(finding, smbv1_enabled, dcs)
        _smb_system_lists(finding, dcs)
        finding.evidence_in_commentary = True
        findings.append(finding)

    if anonymous_enumeration:

        finding = load_finding("smb", "SMB-003")
        observed_shares = any(result["anonymous_shares"] for result in anonymous_enumeration)
        if observed_shares:
            finding.commentary_note = (
                "The ability to enumerate share names does not confirm access to "
                "their contents."
            )
        finding.show_affected_assets = False
        finding.evidence_table = _anonymous_smb_list(anonymous_enumeration)
        finding.evidence_in_commentary = True

        for result in anonymous_enumeration:
            finding.affected_assets.append(result["host"])

        finding.affected_assets = sorted(set(finding.affected_assets))
        findings.append(finding)

    if writable_shares:

        finding = load_finding("smb", "SMB-004")
        permission_notes = load_finding_definition("smb", "SMB-004")["permission_notes"]
        reported_permissions = {
            permission for _, share in writable_shares for permission in share["permissions"]
        }
        finding.commentary_note = "\n\n".join([
            finding.commentary_note.strip(),
            *(note for permission, note in permission_notes.items()
              if permission in reported_permissions),
        ])
        finding.commentary = finding.commentary.format(
            share_description=count_form(
                len(writable_shares),
                "one share",
                "multiple shares",
            ),
            operator=standard_user,
        )
        finding.show_affected_assets = False
        grouped_shares: dict[tuple[str, frozenset[str]], list[ShareAccess]] = {}
        for host, share in writable_shares:
            grouped_shares.setdefault((host, frozenset(share["permissions"])), []).append(share)
        finding.evidence_table = EvidenceTable(
            introduction=(
                "The following shares had write-related permissions reported "
                f"for `{standard_user}` (standard user):"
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

        for host, share in writable_shares:
            finding.affected_assets.append(host)

        finding.affected_assets = sorted(set(finding.affected_assets))
        findings.append(finding)

    config_evidence = dc_evidence + host_evidence
    screenshot_labels = {
        "SMB-001": "SMB signing was not enforced",
        "SMB-002": "SMBv1 was enabled",
        "SMB-003": "Anonymous SMB enumeration was permitted",
        "SMB-004": "Write-related SMB share permissions",
    }
    for finding in findings:
        if finding.id != "SMB-004":
            finding.commentary_note = "\n\n".join(filter(
                None, (finding.commentary_note, assessment_note)
            ))
        finding.commentary_note_after_evidence = True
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
            record_names = {
                f"smb-share-access-{alias}"
                for host in finding.affected_assets
                for alias in writable_aliases[host]
            }
        else:
            continue
        if finding.id == "SMB-001":
            continue
        matching = [record for record in records if record.name in record_names]
        if finding.id == "SMB-004":
            canonical_hosts = {
                alias: host for host, aliases in writable_aliases.items() for alias in aliases
            }
            samples: dict[str, CheckEvidence] = {}
            for record in matching:
                alias = record.name.removeprefix("smb-share-access-")
                samples.setdefault(canonical_hosts[alias], record)
            dc_matches = [
                record for host, record in samples.items()
                if host.rstrip(".").casefold() in dcs
            ]
            host_matches = [
                record for host, record in samples.items()
                if host.rstrip(".").casefold() not in dcs
            ]
            for group, singular, plural in (
                (dc_matches, "DC", "DCs"), (host_matches, "host", "hosts"),
            ):
                if not group:
                    continue
                record = group[0]
                output = _writable_share_excerpt(record.stdout)
                host = canonical_hosts[record.name.removeprefix("smb-share-access-")]
                aliases = writable_aliases[host]
                if len(aliases) > 1:
                    output = "Tested aliases: " + ", ".join(sorted(aliases)) + "\n" + output
                if len(group) > 1:
                    remaining = len(group) - 1
                    output += f"\n(+{remaining} more {count_form(remaining, singular, plural)})"
                finding.screenshot_steps.append(ScreenshotStep(
                    "",
                    "Source: Impacket SMBConnection (captured access-check excerpt)\n"
                    f"Operator account: {standard_user}\n"
                    + format_check_evidence(record, output),
                    (
                        r"^Operator account: (?P<hl>.+)$",
                        r"^Share: (?P<hl>.+?); permissions:",
                        r"^Share: .+; permissions: (?P<hl>.*WRITE.*)$",
                    ),
                ))
        else:
            for record in matching[:1]:
                if finding.id == "SMB-003":
                    output = cap_listing(omit_denied_smb_enumeration(record.stdout))
                    highlights = (r"^  (?!\(\+).+",)
                else:
                    rows = _smb_configuration_rows(record.stdout, finding.id)
                    output = "\n".join(f"{label}: {value}" for label, value in rows)
                    highlights = (
                        (r"^SMB signing required: no$",)
                        if finding.id == "SMB-001" else (r"^SMBv1 negotiation: accepted$",)
                    )
                if len(matching) > 1:
                    output += f"\n\n(+{len(matching) - 1} more affected hosts)"
                finding.screenshot_steps.append(ScreenshotStep(
                    "",
                    "Source: Impacket SMBConnection (captured probe output excerpt)\n"
                    + format_check_evidence(record, output),
                    highlights,
                ))
        if finding.screenshot_steps:
            if finding.id != "SMB-004":
                introduction = (
                    "The following summaries show a sample of the captured SMB results:"
                )
                finding.commentary_evidence_intro = introduction
                for step in finding.screenshot_steps:
                    output = (
                        step.output.replace(std_pass, "[REDACTED]") if std_pass else step.output
                    )
                    finding.commentary_excerpts.append(
                        CommentaryExcerpt("", output, "text")
                    )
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

    try:
        session_data = require_session()
    except (RuntimeError, ValueError, OSError):
        session_data = ensure_assessment_session()
    if session_data.get("session_source") != "check-fallback":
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

    def add_asrep_evidence(finding: Finding) -> None:
        command = next((record for record in asrep_evidence if record.name == "asreproast"), None)
        if command and command.command:
            finding.commentary_evidence_intro = "The captured command was:"
            finding.commentary_excerpts.append(CommentaryExcerpt(
                "",
                format_check_evidence(CheckEvidence(command.name, command.command, "", "")),
                "bash",
            ))
        for record in asrep_evidence:
            if record.name != "asreproast-hashes":
                continue
            rows = _asrep_evidence_rows(finding, record.stdout)
            groups_by_account = {
                row[0].casefold(): row[1]
                for row in finding.evidence_table.rows if len(row) > 1
            } if finding.evidence_table else {}
            if not rows:
                continue
            responses = [response for _, response in rows[:_SCREENSHOT_LIMIT]]
            if len(rows) > _SCREENSHOT_LIMIT:
                responses.append(f"(+{len(rows) - _SCREENSHOT_LIMIT} more responses)")
            finding.commentary_excerpts.append(CommentaryExcerpt(
                "The output file contained the following sample of redacted AS-REP responses:",
                "\n".join(responses),
                "text",
            ))
            blocks = []
            for account, response in rows[:_SCREENSHOT_LIMIT]:
                block = f"Account: {account}\nAS-REP response: {response}"
                group = groups_by_account.get(account.partition("@")[0].casefold())
                if group:
                    block += f"\nCorrelated privileged groups: {group}"
                blocks.append(block)
            if len(rows) > _SCREENSHOT_LIMIT:
                blocks.append(f"(+{len(rows) - _SCREENSHOT_LIMIT} more responses)")
            finding.screenshot_steps.append(ScreenshotStep(
                "Captured AS-REP responses",
                f"Target: {session_data['dc_ip']}\n"
                "Source: GetNPUsers.py response records\n"
                "Authentication: none\n\n" + "\n\n".join(blocks),
                (
                    r"^Account: .+", r"^AS-REP response: .+",
                    r"^Correlated privileged groups: (?P<hl>.+)$",
                ),
            ))
        finding.commentary_note_after_evidence = True

    for finding in findings:
        add_asrep_evidence(finding)
    record_findings(findings)
    groups: dict[str, list[str]] | None = {}
    if asrep_results["accounts"]:
        if std_pass is None and standard_user_available() is None:
            console.print()
            std_pass = authenticate_standard_user()
        if std_pass is not None:
            try:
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
                    add_asrep_evidence(finding)
                record_findings(privileged_findings)
            except CheckExecutionError as exc:
                record_incomplete("AS-REP privileged membership", "", str(exc))
                groups = None
                for finding in findings:
                    finding.commentary_note = "\n\n".join(filter(None, (
                        finding.commentary_note,
                        "Privileged group membership could not be fully assessed; see the "
                        "assessment's incomplete-check results.",
                    )))
        else:
            groups = None
    console.print(account_group_table(asrep_results["accounts"], groups))

    return std_pass
