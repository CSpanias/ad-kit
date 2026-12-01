import ast
import re
import shlex

from rich.table import Table

from ad_kit.checks.adcs import SUPPORTED_ESC_CLASSES, adcs_check
from ad_kit.checks.builtin_accounts import builtin_accounts_check
from ad_kit.checks.coercion import coercion_check, extract_hostname
from ad_kit.checks.dcsync import (
    dcsync_check,
    dcsync_findings,
    is_dcsync_ace_for_trustees,
    is_msol_trustee,
)
from ad_kit.checks.delegations import delegation_check
from ad_kit.checks.kerberoast import kerberoast_check
from ad_kit.checks.ldap_info import is_sensitive_value, ldap_info_check
from ad_kit.checks.privileged_excessive import (
    ADMIN_COUNT_THRESHOLD,
    privileged_excessive_check,
)
from ad_kit.core.checks import (
    CheckEvidence,
    capture_check_evidence,
    format_check_evidence,
    load_dc_hostnames,
)
from ad_kit.core.console import (
    account_group_table,
    console,
    object_text,
    print_info,
    print_section,
)
from ad_kit.core.evidence_view import (
    condense_groups,
    ldap_header,
    redact_roast_hashes,
    select_aces,
    select_certipy_blocks,
    select_ldap_flag_objects,
    select_ldap_objects,
)
from ad_kit.core.exceptions import ADKitError
from ad_kit.core.finding import EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.findings import (
    format_counted_commentary,
    load_finding,
    load_finding_definition,
)
from ad_kit.core.util import count_form, escape_evidence_value, progress, require_session
from ad_kit.reporting.results import record_findings

from .credentials import authenticate_standard_user

_SCREENSHOT_TABLE_LIMIT = 5

def _inline_code(value: str) -> str:
    value = " ".join(value.split())
    ticks = "`" * (max((len(match) for match in re.findall(r"`+", value)), default=0) + 1)
    padding = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{ticks}{padding}{value}{padding}{ticks}"


def _safe_command(record: CheckEvidence) -> str:
    arguments: list[str] = []
    skip_next = False
    for argument in record.command:
        if skip_next:
            skip_next = False
            continue
        if argument in {"-p", "--password"}:
            arguments.extend((argument, "[REDACTED]"))
            skip_next = True
            continue
        if argument.startswith(("--password=", "password=")):
            option = argument.partition("=")[0]
            arguments.append(f"{option}=[REDACTED]")
            continue
        if argument == "-outputfile":
            arguments.extend((argument, "<captured output file>"))
            skip_next = True
            continue
        credential = re.match(r"^([^/\s]+/[^:\s]+):", argument)
        if credential:
            arguments.append(f"{credential.group(1)}:[REDACTED]")
            continue
        if argument == "[REDACTED]":
            continue
        if argument.casefold().endswith("dc-hostnames.txt"):
            arguments.append("<domain controller inventory>")
        else:
            arguments.append(argument)
    return shlex.join(arguments)


def _screenshot_table_limit(table: EvidenceTable) -> int:
    limit = _SCREENSHOT_TABLE_LIMIT
    if table.display_limit is not None:
        limit = min(limit, max(0, table.display_limit))
    return min(limit, len(table.rows))


def _bounded_screenshot_table(table: EvidenceTable) -> EvidenceTable:
    shown = _screenshot_table_limit(table)
    omitted = len(table.rows) - shown
    note = table.omission_note
    if omitted:
        screenshot_note = (
            f"Showing {shown} of {len(table.rows)} rows in this screenshot; "
            f"{omitted} additional rows are omitted. Full finding evidence is unchanged."
        )
        note = f"{note}\n\n{screenshot_note}" if note else screenshot_note
    return EvidenceTable(
        table.introduction,
        table.columns,
        list(table.rows),
        display_limit=shown,
        omission_note=note,
    )


def _limit_ace_blocks(text: str, limit: int = _SCREENSHOT_TABLE_LIMIT) -> str:
    start = re.compile(r"ACE\[\s*\d+\s*\]\s+info", re.IGNORECASE)
    lines = text.splitlines()
    starts = [index for index, line in enumerate(lines) if start.search(line)]
    if len(starts) <= limit:
        return text

    shown = lines[:starts[0]]
    for position in range(limit):
        first = starts[position]
        last = starts[position + 1]
        shown.extend(lines[first:last])
    omitted = len(starts) - limit
    shown.append(f"(+{omitted} more matching ACE blocks)")
    diagnostics = [
        line for line in lines
        if re.match(
            r"^\s*(?:(?:\[\*\]|\[!\])\s*)?(?:Error|Warning|Failure|Result|Incomplete)\b",
            line,
            re.IGNORECASE,
        )
        and line not in shown
    ]
    shown.extend(diagnostics)
    return "\n".join(shown)


def _is_default_search_base(value: str) -> bool:
    return bool(re.fullmatch(r"DC=[^,]+(?:,\s*DC=[^,]+)*", value, re.IGNORECASE))


def _ldap_detail_lines(text: str) -> list[str]:
    fields = []
    for line in text.splitlines():
        if line.startswith(("Target:", "Bind response:", "Filter:", "Error:")):
            fields.append(line)
        elif line.startswith("Search base:"):
            if not _is_default_search_base(line.split(":", 1)[1].strip()):
                fields.append(line)
        elif line.startswith("Search response:"):
            response = line.partition(":")[2].strip().casefold()
            if not response.startswith("success;"):
                fields.append(line)
    return fields


def _apply_finding_presentation(
    finding: Finding,
    title: str,
    records: list[CheckEvidence],
    record_names: set[str],
    *,
    screenshot_table: EvidenceTable | None = None,
    record_prefixes: tuple[str, ...] = (),
    notes: tuple[str, ...] = (),
    include_screenshot_table: bool = True,
) -> None:
    """Add a readable evidence-table screenshot and concise captured details."""
    table = screenshot_table or finding.evidence_table
    if include_screenshot_table and table is not None and table.rows:
        if finding.screenshot_steps:
            finding.screenshot_steps[0].new_card = True
        finding.screenshot_steps.insert(
            0,
            ScreenshotStep(
                title, new_card=True, table=_bounded_screenshot_table(table)
            ),
        )

    details: list[str] = []
    for record in records:
        if record.name not in record_names and not record.name.startswith(record_prefixes):
            continue
        fields = _ldap_detail_lines(record.stdout)
        if record.command:
            command = _safe_command(record)
            if command:
                fields.insert(0, f"Command: {command}")
        if record.stderr.strip():
            fields.append(f"Command error: {record.stderr.strip()}")
        if not fields:
            continue
        details.append(
            f"**{record.name}**:\n\n"
            + "\n".join(
                f"- {line.split(':', 1)[0]}: {_inline_code(line.split(':', 1)[1].strip())}"
                for line in fields
            )
        )
    details.extend(notes)
    if not details:
        details.append(
            "**Captured technical evidence**:\n\n"
            "- Query or command details were not available in the captured check output."
        )
    finding.technical_details = "\n\n".join(details)


def _kerberoast_screenshot_output(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines()
        if line.strip() != "[-] CCache file is not found. Skipping..."
    )


def _kerberoast_screenshot_sample(text: str, names: list[str], limit: int = 5) -> str:
    lines = _kerberoast_screenshot_output(text).splitlines()
    header = next((
        re.match(r"^ServicePrincipalName\s+(?P<name>Name)\s+(?P<member>MemberOf)\s", line)
        for line in lines if line.startswith("ServicePrincipalName ")
    ), None)
    rows = []
    wanted = {name.casefold() for name in names}
    for line in lines:
        if line.startswith(("ServicePrincipalName ", "-", "[", "Error:")):
            continue
        if header is not None:
            account = line[header.start("name"):header.start("member")].strip()
            spn = line[:header.start("name")].strip()
            if account.casefold() not in wanted or not spn:
                continue
        else:
            match = next((
                match for name in sorted(names, key=len, reverse=True)
                if (match := re.match(
                    r"^(?P<spn>\S+)\s+" + re.escape(name) + r"\s", line, re.IGNORECASE
                ))
            ), None)
            if match is None:
                continue
            spn = match.group("spn")
            account = line[match.end("spn"):match.end()].strip()
        rows.append(f"Account: {account}\nSPN: {spn}")
    shown = rows[:limit]
    if len(rows) > limit:
        shown.append(f"(+{len(rows) - limit} more SPN rows)")
    shown.extend(line for line in lines if line.startswith(("[-]", "Error:")))
    return "\n\n".join(shown)


def _adcs_proof_excerpt(text: str, finding_id: str) -> str:
    patterns = {
        "ADCS-ESC1": re.compile(
            r"^(?:Template Name|Enrollee Supplies Subject|Client Authentication|"
            r"Requires Manager Approval|(?:Authorized|Number of Authorized) Signatures"
            r"(?: Required)?|ESC1)\s*:",
            re.IGNORECASE,
        ),
        "ADCS-ESC8": re.compile(
            r"^(?:CA Name|Web Enrollment|HTTP|ESC8)\s*:", re.IGNORECASE
        ),
        "ADCS-ESC15": re.compile(
            r"^(?:Template Name|Schema Version|Enrollee Supplies Subject|ESC15)\s*:",
            re.IGNORECASE,
        ),
    }
    pattern = patterns.get(finding_id)
    if pattern is None:
        return text
    lines = [line for line in text.splitlines() if pattern.search(line.strip())]
    if not lines:
        return text
    lines.extend(
        line for line in text.splitlines()
        if re.match(
            r"^\s*(?:(?:\[\*\]|\[!\])\s*)?(?:Error|Warning|Failure|Incomplete)\b",
            line,
            re.IGNORECASE,
        )
        and line not in lines
    )
    return "\n".join(lines)


def _expected_dcsync_sids(session_data: dict) -> set[str]:
    saved = session_data.get("expected_dcsync_sids", [])
    if not isinstance(saved, list) or not all(
        isinstance(sid, str) and re.fullmatch(r"S-\d+(?:-\d+)+", sid, re.IGNORECASE)
        for sid in saved
    ):
        raise ADKitError("Invalid expected DCSync SID list in assessment session.")
    return {sid.upper() for sid in saved}


def run_privileged_group_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute privileged group, DCSync-right, and built-in account checks.

    This check evaluates membership of selected privileged Active Directory
    groups, built-in account status, and non-default DCSync replication rights.

    Findings identify privileged membership that warrants review.
    """

    session_data = require_session()

    print_section("Privileged Group Membership")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with progress("Reviewing privileged group membership..."):

        with capture_check_evidence() as privilege_evidence:
            privileged_results, findings = privileged_excessive_check(
                session_data["dc_ip"],
                session_data["standard_user"],
                std_pass,
            )
        for finding in findings:
            if (
                finding.id == "PRIV-001" and finding.evidence_table is not None
                and any(record.name == "privileged-group-review" for record in privilege_evidence)
            ):
                review_rows: list[tuple[str, ...]] = [
                    (
                        group, f"{users} ({percentage})",
                        f"{groups} {count_form(int(groups), 'group', 'groups')}, "
                        f"{computers} {count_form(int(computers), 'computer', 'computers')}, "
                        f"{other} other",
                        reason,
                    )
                    for group, users, percentage, groups, computers, other, reason
                    in finding.evidence_table.rows
                ]
                if std_pass:
                    review_rows = [
                        tuple(value.replace(std_pass, "[REDACTED]") for value in row)
                        for row in review_rows
                    ]
                finding.screenshot_steps.append(ScreenshotStep(
                    "Privileged group review",
                    f"Target: {session_data['dc_ip']}\nSource: authenticated LDAP searches\n"
                    f"Enabled domain users: {privileged_results['enabled_users']}",
                    new_card=True,
                    table=EvidenceTable(
                        "", ("Group", "Enabled users", "Other members", "Review criterion"),
                        review_rows,
                    ),
                ))
                finding.technical_details = (
                    "- Privileged group membership and enabled user accounts were checked "
                    "using authenticated LDAP searches with Impacket's `LDAPConnection` "
                    "([https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py]"
                    "(https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)).\n"
                    "- Membership includes direct, nested and primary-group members; "
                    "testing-account exclusions were applied.\n"
                    "- Counts and review criteria were derived from the query results; "
                    "they do not establish that access is excessive."
                )
                continue
            if finding.id == "PRIV-002" and any(
                record.name == "privileged-enabled-users" for record in privilege_evidence
            ):
                result = privileged_results["admin_count"]
                members = result["members"]
                summary_rows: list[tuple[str, ...]] = [
                    ("Enabled domain users", str(privileged_results["enabled_users"])),
                    ("Accounts with adminCount=1", str(result["member_count"])),
                    ("Percentage of enabled users", f"{result['percentage']:.1f}%"),
                    ("Sample accounts", ", ".join(members[:5]) or "None returned"),
                ]
                if len(members) > 5:
                    summary_rows[-1] = (
                        summary_rows[-1][0], summary_rows[-1][1] + f" (+{len(members) - 5} more)"
                    )
                if std_pass:
                    summary_rows = [
                        tuple(value.replace(std_pass, "[REDACTED]") for value in row)
                        for row in summary_rows
                    ]
                finding.screenshot_steps.append(ScreenshotStep(
                    "Protected account review",
                    f"Target: {session_data['dc_ip']}\nSource: authenticated LDAP search",
                    new_card=True,
                    table=EvidenceTable("", ("Field", "Observed value"), summary_rows),
                ))
                _apply_finding_presentation(
                    finding, "Protected account review", privilege_evidence,
                    {"privileged-enabled-users"}, include_screenshot_table=False,
                )
                finding.technical_details = "\n".join(
                    "- " + line for record in privilege_evidence
                    if record.name == "privileged-enabled-users"
                    for line in _ldap_detail_lines(record.stdout)
                    if not line.startswith("Bind response:")
                )
                continue
            for record in privilege_evidence:
                if record.name == "privileged-enabled-users":
                    title = "Enabled user accounts"
                    if finding.id == "PRIV-002":
                        view = select_ldap_flag_objects(
                            record.stdout, "adminCount", "1", noun="accounts"
                        )
                        proof = (r"^Filter:", r"^Search response:", r"^Object:")
                    else:
                        view = ldap_header(record.stdout)
                        proof = (r"^Search response:",)
                elif record.name == "privileged-groups" and finding.id == "PRIV-001":
                    title = "Privileged group directory objects"
                    view = condense_groups(
                        record.stdout,
                        [row[0] for row in finding.evidence_table.rows]
                        if finding.evidence_table is not None else [],
                    )
                    proof = (r"^Group:",)
                elif record.name == "privileged-group-review" and finding.id == "PRIV-001":
                    title = "Privileged group review summary"
                    view = record.stdout
                    proof = (r"^Group:",)
                else:
                    continue
                finding.screenshot_steps.append(
                    ScreenshotStep(
                        title, format_check_evidence(record, view), proof,
                        wide=finding.id == "PRIV-002", wrap=finding.id != "PRIV-002",
                    )
                )
            _apply_finding_presentation(
                finding,
                "Privileged group review",
                privilege_evidence,
                (
                    {"privileged-enabled-users", "privileged-groups"}
                    if finding.id == "PRIV-001"
                    else {"privileged-enabled-users"}
                ),
                include_screenshot_table=finding.id not in {"PRIV-001", "PRIV-002"},
            )
        record_findings(findings)
        with capture_check_evidence() as builtin_evidence:
            builtin_accounts, builtin_account_findings = builtin_accounts_check(
                session_data["dc_ip"],
                session_data["domain"],
                session_data["standard_user"],
                std_pass,
            )
        for finding in builtin_account_findings:
            account_key = "guest" if finding.id == "PRIV-003" else "administrator"
            account = builtin_accounts[account_key]
            control = account["user_account_control"]
            if control is None:
                raise RuntimeError("Enabled built-in account has no userAccountControl value.")
            label = "Guest" if account_key == "guest" else "Administrator"
            account_name = account["account_name"]
            if std_pass:
                account_name = account_name.replace(std_pass, "[REDACTED]")
            for record in builtin_evidence:
                if record.name != "builtin-account-status":
                    continue
                screenshot_output = "\n".join(filter(None, (
                    next((line for line in record.stdout.splitlines()
                          if line.startswith("Target: ")), ""),
                    "Source: authenticated LDAP search by SID",
                    f"Account: {label} (RID {account['rid']})",
                    f"sAMAccountName: {escape_evidence_value(account_name)}",
                    f"userAccountControl: {control}",
                    "Status: Enabled (ACCOUNTDISABLE flag not set)",
                )))
                if std_pass:
                    screenshot_output = screenshot_output.replace(std_pass, "[REDACTED]")
                finding.screenshot_steps.append(ScreenshotStep(
                    f"Built-in {label} account",
                    screenshot_output,
                    (r"^Account:.*", r"^sAMAccountName:.*", r"^Status: Enabled.*"),
                ))
            _apply_finding_presentation(
                finding, "Built-in account status", builtin_evidence,
                {"builtin-account-status"},
                include_screenshot_table=False,
            )
            finding.technical_details = "\n".join(
                "- " + line for record in builtin_evidence
                if record.name == "builtin-account-status"
                for line in _ldap_detail_lines(record.stdout)
                if not line.startswith("Bind response:")
            )
        record_findings(builtin_account_findings)
        administrative_accounts = {
            member
            for group_name in ("Domain Admins", "Enterprise Admins")
            for member in privileged_results["groups"][group_name]["members"]
        }
        try:
            dc_hostnames = load_dc_hostnames()
        except FileNotFoundError:
            dc_hostnames = []
            print_info(
                "Domain Controller hostname inventory is unavailable; "
                "excluding default controller groups only."
            )

        with capture_check_evidence() as dcsync_evidence:
            dcsync_trustees = dcsync_check(
                session_data["dc_ip"],
                session_data["domain"],
                session_data["standard_user"],
                std_pass,
                administrative_accounts,
                dc_hostnames,
            )

    expected_dcsync_sids = _expected_dcsync_sids(session_data)
    dcsync_trustees = [
        trustee for trustee in dcsync_trustees
        if trustee["complete"]
        and (
            "GenericAll" in trustee["rights"]
            or (
                not is_msol_trustee(trustee)
                and (
                    trustee["name"].strip().casefold() == "unknown"
                    or trustee["name"].strip().rsplit("\\", 1)[-1].casefold()
                    == "cisco_connector"
                    or trustee["sid"].upper() not in expected_dcsync_sids
                )
            )
        )
    ]
    replication_findings = dcsync_findings(dcsync_trustees)
    for finding in replication_findings:
        sids = {trustee["sid"].casefold() for trustee in dcsync_trustees}
        finding.screenshot_steps.extend(
            ScreenshotStep(
                "DCSync access control",
                format_check_evidence(
                    record,
                    _limit_ace_blocks(
                        select_aces(
                            record.stdout,
                            lambda block: is_dcsync_ace_for_trustees(block, sids),
                        )
                    ),
                ),
                (
                    r"Trustee \(SID\)\s*:",
                    r"Object type \(GUID\)\s*:.*DS-Replication",
                    r"Access mask\s*:.*(?:GenericAll|FullControl)",
                ),
                wide=True,
                wrap=False,
            )
            for record in dcsync_evidence if record.name == "dcsync-rights"
        )
        details = [
            "- The domain DACL was read using Impacket's `dacledit.py` "
            "([https://github.com/fortra/impacket/blob/master/examples/dacledit.py]"
            "(https://github.com/fortra/impacket/blob/master/examples/dacledit.py)).",
            "- Trustee account types and, where applicable, account status were checked "
            "using authenticated LDAP searches.",
            "- This is not an effective-permissions calculation; deny entries and "
            "group membership may affect access.",
        ]
        if any("GenericAll" in trustee["rights"] for trustee in dcsync_trustees):
            details.append(
                "- Domain-wide `GenericAll` grants full control, including core replication rights."
            )
        if finding.technical_details:
            details.append(finding.technical_details)
        finding.technical_details = "\n".join(details)
    record_findings(replication_findings)

    table = Table()

    table.add_column("Group / Indicator", style="cyan")
    table.add_column("Enabled Users", style="green")
    table.add_column("% Enabled Users", style="yellow")
    table.add_column("Groups", style="cyan")
    table.add_column("Computers", style="cyan")
    table.add_column("Other", style="cyan")
    table.add_column("Assessment", style="red")

    for group, data in privileged_results["groups"].items():

        percentage = data["percentage"]

        table.add_row(
            group,
            str(data["member_count"]),
            f"{percentage:.1f}%",
            str(data["group_count"]),
            str(data["computer_count"]),
            str(data["other_count"]),
            (
                "[yellow]Review[/yellow]"
                if data["review"]
                else "Below review trigger"
            ),
        )

    admin_count = privileged_results["admin_count"]
    table.add_row(
        "adminCount=1 accounts",
        str(admin_count["member_count"]),
        f"{admin_count['percentage']:.1f}%",
        "-", "-", "-",
        (
            "[yellow]Review[/yellow]"
            if admin_count["percentage"] >= ADMIN_COUNT_THRESHOLD
            else "[green]✓ Normal[/green]"
        ),
    )

    console.print(table)

    account_table = Table(title="Built-in Account Status")
    account_table.add_column("Account", style="cyan")
    account_table.add_column("sAMAccountName", style="green")
    account_table.add_column("Status", style="yellow")

    for account_key, label in (
        ("administrator", "Administrator (RID 500)"),
        ("guest", "Guest (RID 501)"),
    ):
        account = builtin_accounts[account_key]
        enabled = account["enabled"]
        status = (
            "[yellow]Unknown[/yellow]"
            if enabled is None
            else "[yellow]Enabled[/yellow]"
            if enabled and account_key == "administrator"
            else "[red]Enabled[/red]"
            if enabled
            else "[green]Disabled[/green]"
        )
        account_table.add_row(label, account["account_name"], status)

    console.print()
    console.print(account_table)

    dcsync_table = Table(title="Unexpected DCSync Principals")
    dcsync_table.add_column("Trustee", style="cyan")
    dcsync_table.add_column("SID", style="green")
    dcsync_table.add_column("Rights", style="yellow")
    dcsync_table.add_column("Status", style="yellow")

    if dcsync_trustees:
        for trustee in dcsync_trustees:
            dcsync_table.add_row(
                trustee["name"],
                trustee["sid"],
                ", ".join(trustee["rights"]),
                trustee.get("account_status", "unknown").capitalize(),
            )
    else:
        dcsync_table.add_row("No unexpected trustees found", "", "", "")

    console.print()
    console.print(dcsync_table)


def run_delegation_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute Active Directory delegation assessment checks.

    This check identifies unconstrained delegation, constrained delegation with
    protocol transition, and resource-based constrained delegation.

    Findings are generated where delegation configurations introduce an 
    increased risk of impersonation, privilege escalation, or compromise of 
    privileged accounts.
    """

    session_data = require_session()

    print_section("Delegation")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Reviewing delegation configuration..."):

        delegation_results, findings = (
            delegation_check(
                session_data["dc_ip"],
                session_data["standard_user"],
                std_pass,
            )
        )

    table = Table()

    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")
    table.add_column("Object", style="yellow")

    table.add_row(
        "Unconstrained Delegation",
        str(len(delegation_results["unconstrained"])),
        object_text(delegation_results["unconstrained"]),
    )

    table.add_row(
        "Protocol Transition",
        str(len(delegation_results["protocol_transition"])),
        object_text(delegation_results["protocol_transition"]),
    )

    table.add_row(
        "Resource-Based Constrained Delegation",
        str(len(delegation_results["resource_based"])),
        object_text([
            f"{principal} -> {resource}"
            for principal, resource in delegation_results["resource_based"]
        ]),
    )

    console.print(table)

    for finding in findings:
        names = sorted({
            str(row[-1] if finding.id == "DELEG-004" else row[0]).rsplit("\\", 1)[-1]
            for row in (finding.evidence_table.rows if finding.evidence_table else [])
        })
        title = {
            "DELEG-001": "Unconstrained delegation configuration",
            "DELEG-002": "Constrained delegation (protocol transition) configuration",
            "DELEG-004": "Resource-based constrained delegation configuration",
        }.get(finding.id, "Delegation configuration")
        if finding.id == "DELEG-003":
            rows = finding.evidence_table.rows if finding.evidence_table else []
            types = [row[1] for row in rows]
            has_unconstrained = any("Unconstrained" in value for value in types)
            has_transition = any("Protocol Transition" in value for value in types)
            labels = [
                label for present, label in (
                    (has_unconstrained, "Unconstrained"),
                    (has_transition, "Constrained with Protocol Transition"),
                )
                if present
            ]
            if labels:
                title = f"Delegation configuration ({', '.join(labels)})"
        details = [
            "- Delegation attributes were checked using authenticated LDAP searches with "
            "Impacket's `LDAPConnection` "
            "([https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py]"
            "(https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py))."
        ]
        for record in evidence:
            if record.name != "delegation-find":
                continue
            if finding.evidence_table is not None:
                evidence_table = _bounded_screenshot_table(finding.evidence_table)
                evidence_table.introduction = ""
                observations = {}
                for name in names:
                    selected = select_ldap_objects(
                        record.stdout, "sAMAccountName", [name], limit=1, keep_header=False,
                    )
                    attributes = []
                    for line in selected.splitlines():
                        key, separator, value = line.strip().partition(": ")
                        if not separator:
                            continue
                        if key in {"userAccountControl", "msDS-AllowedToDelegateTo"}:
                            attributes.append(f"{key}: {value}")
                        elif key == "msDS-AllowedToActOnBehalfOfOtherIdentity":
                            attributes.append(f"{key}: returned")
                    observations[name.casefold()] = "; ".join(attributes) or "Not available"
                evidence_table.columns += ("LDAP attributes",)
                evidence_table.rows = [
                    (*row, observations.get(
                        str(row[-1] if finding.id == "DELEG-004" else row[0])
                        .rsplit("\\", 1)[-1].casefold(), "Not available",
                    ))
                    for row in evidence_table.rows
                ]
                if std_pass:
                    evidence_table.rows = [
                        tuple(value.replace(std_pass, "[REDACTED]") for value in row)
                        for row in evidence_table.rows
                    ]
                finding.screenshot_steps.append(ScreenshotStep(
                    title, f"Target: {session_data['dc_ip']}\nSource: authenticated LDAP search",
                    table=evidence_table,
                ))
            for line in record.stdout.splitlines():
                if line.startswith(("Filter: ", "Search response: ", "Error: ")):
                    label, _, value = line.partition(": ")
                    details.append(f"- {label}: {_inline_code(value)}")
            if names:
                sample = select_ldap_objects(
                    record.stdout, "sAMAccountName", names, limit=1, keep_header=False,
                )
                object_line = next(
                    (line for line in sample.splitlines() if line.startswith("Object: ")), None
                )
                if object_line:
                    value = object_line.removeprefix("Object: ")
                    try:
                        decoded = ast.literal_eval(value)
                    except (SyntaxError, ValueError):
                        details.append(f"- Returned object (unparsed): {_inline_code(value)}")
                    else:
                        if isinstance(decoded, str):
                            details.append(f"- Returned object (sample): {_inline_code(decoded)}")
                        else:
                            details.append(f"- Returned object (unparsed): {_inline_code(value)}")
        for record in evidence:
            if not record.name.startswith("delegation-principals-"):
                continue
            errors = [
                line.removeprefix("Error: ") for line in _ldap_detail_lines(record.stdout)
                if line.startswith("Error: ")
            ]
            if record.stderr.strip():
                errors.append(record.stderr.strip())
            details.extend(f"- Principal lookup error: {_inline_code(error)}" for error in errors)
        if finding.id == "DELEG-003" and finding.evidence_table is not None:
            if any(row[-1] == "Unknown" for row in finding.evidence_table.rows):
                details.append(
                    "- Privileged membership lookup was incomplete for one or more accounts."
                )
        finding.technical_details = "\n".join(dict.fromkeys(details))
    record_findings(findings)

def _table_names(finding) -> list[str]:
    table = finding.evidence_table
    if table is None:
        return []
    return sorted({str(row[0]).rsplit("\\", 1)[-1] for row in table.rows})


def run_kerberoast_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute Kerberoasting assessment checks.

    This check identifies Active Directory accounts associated with Service 
    Principal Names (SPNs).

    Findings are generated where Kerberos service tickets can be requested and 
    subjected to offline password cracking attacks.
    """

    session_data = require_session()

    print_section("Kerberoasting")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Checking for Kerberoastable accounts..."):

        kerberoast_results, findings = (
            kerberoast_check(
                session_data["dc_ip"],
                session_data["domain"],
                session_data["standard_user"],
                std_pass,
            )
        )

    console.print(account_group_table(
        kerberoast_results["accounts"], kerberoast_results["privileged_groups"]
    ))

    for finding in findings:
        command_errors = []
        for record in evidence:
            if record.name == "kerberoast":
                safe_record = CheckEvidence(
                    record.name, record.command,
                    _kerberoast_screenshot_output(redact_roast_hashes(record.stdout)),
                    _kerberoast_screenshot_output(redact_roast_hashes(record.stderr)),
                )
                if safe_record.stderr.strip():
                    command_errors.append(
                        f"Command error: {_inline_code(safe_record.stderr.strip())}"
                    )
                names = _table_names(finding)
                sample = _kerberoast_screenshot_sample(safe_record.stdout, names)
                group_rows = [
                    row
                    for row in finding.evidence_table.rows
                    if len(row) > 1 and row[1] not in {"", "-"}
                ] if finding.evidence_table else []
                groups = [f"{row[0]}: {row[1]}" for row in group_rows]
                if groups:
                    sample += "\n\nCorrelated privileged groups:\n" + "\n".join(
                        groups[:_SCREENSHOT_TABLE_LIMIT]
                    )
                    if len(groups) > _SCREENSHOT_TABLE_LIMIT:
                        sample += (
                            f"\n(+{len(groups) - _SCREENSHOT_TABLE_LIMIT} more memberships)"
                        )
                output = format_check_evidence(
                    safe_record, sample if sample else safe_record.stdout
                )
                finding.screenshot_steps.append(
                    ScreenshotStep(
                        "SPN-associated accounts",
                        f"Target: {session_data['dc_ip']}\n"
                        "Source: GetUserSPNs.py (captured output excerpt)\n\n" + output,
                        (
                            r"^Account: .+", r"^SPN: .+",
                            r"\bPrincipal:\s*(?P<hl>.+?)(?=\s+-\s+|$)",
                            *(
                                rf"^{re.escape(row[0])}: (?P<hl>{re.escape(row[1])})$"
                                for row in group_rows
                            ),
                        ),
                    )
                )
        notes = [finding.commentary_note] if finding.commentary_note else []
        if kerberoast_results["privileged_groups"] is None:
            notes.append(
                "Privileged group membership could not be fully assessed; see the "
                "assessment's incomplete-check results."
            )
        notes.extend(command_errors)
        finding.commentary_note = "\n\n".join(notes)
        finding.commentary_note_after_evidence = True
    record_findings(findings)

def run_adcs_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute Active Directory Certificate Services (AD CS) assessment checks.

    This check identifies known ESC attack paths within ADCS certificate 
    templates and Certification Authorities.

    Findings are currently generated for ESC1, ESC8 and ESC15. Additional ESC
    classifications are reported for visibility.
    """

    session_data = require_session()

    print_section("Active Directory Certificate Services")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Reviewing AD CS configuration..."):

        adcs_results, findings = (
            adcs_check(
                session_data["dc_ip"],
                session_data["domain"],
                session_data["standard_user"],
                std_pass,
            )
        )

    table = Table()

    table.add_column("ESC Path", style="cyan")
    table.add_column("Count", style="green")
    table.add_column("Object", style="yellow")

    for esc in SUPPORTED_ESC_CLASSES:

        count = len(adcs_results.get(esc, []))

        if count == 0:
            continue

        table.add_row(esc, str(count), object_text(adcs_results[esc]))

    console.print(table)

    print_info("Findings are currently generated for ESC1, ESC8 and ESC15.")

    esc_proof = {
        "ADCS-ESC1": (
            r"Enrollee Supplies Subject\s*:\s*True", r"Client Authentication\s*:\s*True",
            r"Requires Manager Approval\s*:\s*False",
            r"(?:Authorized|Number of Authorized) Signatures(?: Required)?\s*:\s*0",
            r"ESC1\s*:",
        ),
        "ADCS-ESC8": (
            r"Web Enrollment[^\n]*:\s*(?:Enabled|True)", r"HTTP[^\n]*:\s*(?:Enabled|True)",
            r"ESC8\s*:",
        ),
        "ADCS-ESC15": (
            r"Schema Version\s*:\s*1", r"Enrollee Supplies Subject\s*:\s*True",
            r"ESC15\s*:",
        ),
    }
    def drop_info_lines(text: str) -> str:
        return "\n".join(
            line for line in text.split("\n")
            if not line.lstrip().startswith(("[*]", "[!]"))
            or re.match(
                r"^\s*(?:(?:\[\*\]|\[!\])\s*)?"
                r"(?:Error|Warning|Failure|Incomplete)\b",
                line,
                re.IGNORECASE,
            )
        ).strip("\n")

    def drop_object_control_permissions(text: str) -> str:
        # Object-level template ACL (who can modify the template) is a
        # separate attack path (ESC4) from the ones currently reported
        # (ESC1/ESC8/ESC15); drop it from the evidence as noise.
        header = re.compile(r"^(?P<indent>[ \t]*)Object Control Permissions\s*$")
        lines = text.split("\n")
        out: list[str] = []
        skip_indent: int | None = None
        for line in lines:
            if skip_indent is not None:
                indent = len(line) - len(line.lstrip(" \t"))
                if line.strip() == "" or indent > skip_indent:
                    continue
                skip_indent = None
            match = header.match(line)
            if match:
                skip_indent = len(match.group("indent"))
                continue
            out.append(line)
        return "\n".join(out)

    for finding in findings:
        assets = _table_names(finding)
        adcs_evidence_table = finding.evidence_table
        screenshot_assets = (
            assets[:_screenshot_table_limit(adcs_evidence_table)]
            if adcs_evidence_table is not None else assets
        )
        omitted_assets = len(assets) - len(screenshot_assets)
        for record in evidence:
            if record.name != "adcs-find":
                continue
            quiet = CheckEvidence(
                record.name, record.command,
                drop_object_control_permissions(drop_info_lines(record.stdout)),
                drop_info_lines(record.stderr),
            )
            finding.screenshot_steps.append(ScreenshotStep(
                "AD CS configuration",
                format_check_evidence(
                    quiet,
                    (
                        _adcs_proof_excerpt(
                            select_certipy_blocks(quiet.stdout, screenshot_assets),
                            finding.id,
                        )
                        + (
                            f"\n(+{omitted_assets} more affected objects; "
                            "see finding evidence table)"
                            if omitted_assets else ""
                        )
                    ),
                ),
                esc_proof.get(finding.id, ()),
                wide=True,
                wrap=False,
            ))
        finding.technical_details = (
            "- Certipy's `find` command "
            "([https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)) "
            "enumerated certificate authorities and templates using authenticated access.\n"
            f"- Certipy classified the reported configuration as "
            f"{_inline_code(finding.id.removeprefix('ADCS-'))}; validate exploitability "
            "and access before making changes."
        )
        for record in evidence:
            if record.name == "adcs-find" and record.stderr.strip():
                finding.technical_details += (
                    f"\n- Command error: {_inline_code(record.stderr.strip())}"
                )
    record_findings(findings)

def run_ldap_info_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute LDAP information exposure assessment checks.

    This check reviews commonly accessible LDAP attributes for potentially
    sensitive information, including account descriptions, informational
    fields, and password-related attributes.

    A finding is generated for keyword matches or returned password-attribute
    values, which require further review.
    """

    session_data = require_session()

    print_section("LDAP Information Exposure")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Reviewing LDAP attributes..."):

        ldap_info_results = (
            ldap_info_check(
                session_data["dc_ip"],
                session_data["standard_user"],
                std_pass,
                session_data["domain"],
            )
        )

    findings = []

    sensitive_attributes = []

    for entry in ldap_info_results["descriptions"]:

        if is_sensitive_value(entry["value"]):

            sensitive_attributes.append(
                (
                    entry["user"],
                    entry["value"],
                    "description",
                )
            )

    for entry in ldap_info_results["info_fields"]:

        if is_sensitive_value(entry["value"]):

            sensitive_attributes.append(
                (
                    entry["user"],
                    entry["value"],
                    "info",
                )
            )

    exposed_accounts = [
        ("Sensitive LDAP Attributes", user, attribute, value)
        for user, value, attribute in sensitive_attributes
    ]
    for attribute, lines in (
        ("userPassword", ldap_info_results["user_passwords"]),
        ("unixUserPassword", ldap_info_results["unix_passwords"]),
    ):
        for line in lines:
            match = re.search(
                r"\bUser:\s*(.*?)\s+" + re.escape(attribute) + r":\s*(.*)$",
                line,
                re.IGNORECASE,
            )
            if match and match.group(1).strip():
                exposed_accounts.append(
                    (
                        f"{attribute} Values", match.group(1).strip(),
                        attribute, match.group(2).strip(),
                    )
                )
            else:
                exposed_accounts.append(
                    (f"{attribute} Values", "Unparsed (see evidence)", attribute, "")
                )

    if exposed_accounts:
        detail_table = Table(title="Affected LDAP Attributes")
        detail_table.add_column("Setting", style="cyan")
        detail_table.add_column("Object", style="yellow")
        detail_table.add_column("Attribute", style="yellow")
        detail_table.add_column("Value preview")
        for setting, user, attribute, value in sorted(set(exposed_accounts)):
            preview = (value[:4] if len(value) > 4 else "") + "[REDACTED]"
            detail_table.add_row(setting, object_text([user]), attribute, object_text([preview]))
        console.print(detail_table)
    else:
        print_info("No sensitive LDAP attributes or password values found.")

    attributes = {attribute for _, _, attribute in sensitive_attributes}
    if ldap_info_results["user_passwords"]:
        attributes.add("userPassword")
    if ldap_info_results["unix_passwords"]:
        attributes.add("unixUserPassword")

    if attributes:
        finding = load_finding("ldap_info", "LDAPINFO-001")
        definitions = load_finding_definition("ldap_info", "LDAPINFO-001")["settings"]
        commentary = []
        remediation = []
        references = []
        for attribute in ("description", "info", "userPassword", "unixUserPassword"):
            if attribute not in attributes:
                continue
            content = definitions[attribute]
            commentary.append("- " + content["commentary"])
            remediation.append("- " + content["remediation"])
            references.extend(content["references"])
        finding.commentary = finding.commentary.format(
            operator=_inline_code(session_data["standard_user"]),
        ).strip() + "\n\n" + "\n".join(commentary)
        finding.remediation = finding.remediation.strip() + "\n\n" + "\n".join(remediation)
        finding.references = list(dict.fromkeys(references))
        finding.evidence_table = EvidenceTable(
            "The following LDAP "
            f"{count_form(len(exposed_accounts), 'attribute contained', 'attributes contained')}"
            " potentially sensitive information:",
            ("Object", "Attribute", "Value preview"),
            [
                (
                    user, attribute,
                    (value[:4] if len(value) > 4 else "") + "[REDACTED]",
                )
                for _setting, user, attribute, value in sorted(set(exposed_accounts))
            ],
        )
        finding.evidence_in_commentary = True
        finding.commentary_note_after_evidence = True
        for record in evidence:
            if record.name != "ldap-info":
                continue
            lines = [
                line for line in ldap_header(record.stdout).splitlines()
                if line.startswith((
                    "Target:", "Bind:", "Bind response:", "Filter:", "Search response:", "Error:",
                ))
            ]
            rows = sorted(finding.evidence_table.rows)
            previous_user: str | None = None
            for user, attribute, preview in rows[:_SCREENSHOT_TABLE_LIMIT]:
                if user != previous_user:
                    lines.extend(("", f"Account: {escape_evidence_value(user)}"))
                lines.append(f"  {attribute}: {escape_evidence_value(preview)}")
                previous_user = user
            if len(rows) > _SCREENSHOT_TABLE_LIMIT:
                lines.append(
                    f"(+{len(rows) - _SCREENSHOT_TABLE_LIMIT} more affected attributes)"
                )
            output = format_check_evidence(record, "\n".join(lines))
            if std_pass:
                output = output.replace(std_pass, "[REDACTED]")
            finding.screenshot_steps.append(
                ScreenshotStep(
                    "LDAP information exposure",
                    output,
                    highlights=(
                        r"^Account: (?P<hl>.+)$",
                        r"^  (?P<hl>description|info|userPassword|unixUserPassword):",
                    ),
                )
            )
            errors = [
                line
                for line in _ldap_detail_lines(record.stdout)
                if line.startswith("Error:")
            ]
            if record.stderr.strip():
                errors.append(record.stderr.strip())
            if errors:
                error = "\n".join(errors)
                if std_pass:
                    error = error.replace(std_pass, "[REDACTED]")
                finding.commentary_note = (
                    finding.commentary_note.rstrip()
                    + f"\n\nCaptured query error: {_inline_code(error)}"
                )
        findings.append(finding)

    record_findings(findings)

def run_coercion_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute authentication coercion assessment checks.

    This check identifies Domain Controllers where RPC interfaces associated
    with authentication coercion techniques (PrinterBug, PetitPotam,
    DFSCoerce, MSEven) are reachable and bindable with Standard User
    credentials. No coercion request is sent, so this confirms reachability,
    not a demonstrated outbound authentication callback.

    Findings are generated where Domain Controllers expose coercion attack paths.
    """

    session_data = require_session()

    print_section("Authentication Coercion")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Reviewing coercion attack paths..."):

        coercion_results = (
            coercion_check(
                session_data["standard_user"],
                std_pass,
                session_data["dc_ip"],
            )
        )

    findings = []

    table = Table()

    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")
    table.add_column("Object", style="yellow")
    table.add_column("Methods", style="yellow")

    coercible_dcs = coercion_results["coercion_dcs"]
    for index, (host, techniques) in enumerate(coercible_dcs.items()):
        table.add_row(
            "Coercible DCs" if index == 0 else "",
            str(len(coercible_dcs)) if index == 0 else "",
            object_text([host]),
            object_text([", ".join(techniques)]),
        )
    if not coercible_dcs:
        table.add_row("Coercible DCs", "0", "-", "-")

    console.print(table)

    if coercible_dcs:

        finding = load_finding("coercion", "COERCE-001")
        affected = {host.rstrip(".").casefold() for host in coercible_dcs}
        finding.affected_assets.extend(sorted(affected))
        finding.show_affected_assets = False
        format_counted_commentary(finding, len(affected), "system", "systems")

        hosts = sorted(coercible_dcs)
        finding.evidence_table = EvidenceTable(
            "The following "
            f"{count_form(len(hosts), 'DC had', 'DCs had')} "
            "a reachable RPC interface for the following coercion techniques:",
            ("Domain Controller and methods",),
            [(f"{host}: {', '.join(coercible_dcs[host])}",) for host in hosts],
        )
        finding.evidence_in_commentary = True

        findings.append(finding)

    if findings:
        record = next((item for item in evidence if item.name == "coercion-plus"), None)
        lines = []
        if record is not None:
            for line in record.stdout.splitlines():
                if "VULNERABLE," not in line or (host := extract_hostname(line)) is None:
                    continue
                method = line.split("VULNERABLE,", 1)[1].strip()
                if method in coercible_dcs.get(host, []):
                    lines.append((host, line))

        if record is not None and lines:
            print_section("Authentication Coercion - Command Evidence")
            sample_host = lines[0][0]
            sample_lines = [line for host, line in lines if host == sample_host]
            sample = "\n".join(sample_lines)
            output = format_check_evidence(record, sample)
            console.print(output, markup=False, highlight=False)
            additional_hosts = len(findings[0].affected_assets) - 1
            screenshot_output = output
            if additional_hosts:
                noun = count_form(additional_hosts, "host", "hosts")
                screenshot_output += f"\n\n(+{additional_hosts} more {noun})"
            findings[0].screenshot_steps.append(ScreenshotStep(
                "Authentication coercion results", screenshot_output, (r"VULNERABLE",),
            ))
        findings[0].technical_details = (
            "- NetExec's `coerce_plus` "
            "([https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/coerce_plus.py]"
            "(https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/coerce_plus.py)) "
            "module checked RPC interface reachability using authenticated connections.\n"
            "- No coercion request was sent; outbound authentication was not verified."
        )

    record_findings(findings)
