import re

import typer
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from ad_kit.checks.dns import dns_record_creation_check
from ad_kit.checks.local_admin import local_admin_check
from ad_kit.checks.maq import delete_machine_account, maq_check
from ad_kit.checks.password_not_required import password_not_required_check
from ad_kit.checks.passwords import (
    UNKNOWN,
    FineGrainedPolicy,
    fine_grained_password_policies,
    password_policy_assessment,
    password_policy_check,
    resultant_password_policy,
    resultant_policy_name,
)
from ad_kit.checks.pre2k import (
    pre2k_check,
    resolve_dc_hostname,
    validate_pre2k_ldap,
)
from ad_kit.core.checks import (
    CheckEvidence,
    capture_check_evidence,
    cleanup_test_artifact,
    duration_to_minutes,
    format_check_evidence,
    warn_test_artifact_remaining,
)
from ad_kit.core.console import (
    account_group_table,
    console,
    object_text,
    print_info,
    print_section,
)
from ad_kit.core.exceptions import ADKitError, CheckExecutionError
from ad_kit.core.finding import CommentaryExcerpt, EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.findings import (
    format_counted_commentary,
    load_finding,
    load_finding_definition,
)
from ad_kit.core.privileged import get_account_privileged_groups
from ad_kit.core.util import (
    count_form,
    count_text,
    escape_evidence_value,
    progress,
    require_collected_data,
    require_session,
)
from ad_kit.reporting.results import record_findings, record_incomplete

from .credentials import (
    authenticate_domain_admin,
    authenticate_standard_user,
    domain_admin_available,
)

_PRE2K_PROOF = (
    r"^.*TGT successfully obtained.*$",
    r"^Bind response: authenticated.*$",
    r"^Account: (?P<hl>.+)$",
)


def run_local_admin_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute local administrator access assessment checks.

    This check determines whether the supplied standard user account possesses
    local administrator privileges on any domain-joined systems.

    Findings are generated where local administrative access is identified on
    member servers, workstations, or Domain Controllers.
    """

    session_data = require_session()
    require_collected_data(
        session_data, "domain_computers_exported", "Domain computer"
    )

    print_section("Local Administrator Access")

    if std_pass is None:

        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Checking local administrator access..."):

        local_admin_results = (
            local_admin_check(
                session_data["dc_ip"],
                session_data["domain"],
                session_data["standard_user"],
                std_pass,
            )
        )

    table = Table()

    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")
    table.add_column("Object", style="yellow")

    table.add_row(
        "Hosts",
        str(len(local_admin_results["hosts"])),
        object_text(local_admin_results["hosts"]),
    )

    table.add_row(
        "Domain Controllers",
        str(len(local_admin_results["domain_controllers"])),
        object_text(local_admin_results["domain_controllers"]),
    )

    console.print(table)

    no_dns_hosts = local_admin_results.get("no_dns_hosts", [])
    if no_dns_hosts:
        count = len(no_dns_hosts)
        print_info(
            f"Skipped {count} {count_form(count, 'host', 'hosts')} "
            "without A or AAAA DNS records."
        )

    findings = []

    if local_admin_results["hosts"]:

        finding = load_finding("local_admin", "LA-001")
        format_counted_commentary(
            finding,
            len(local_admin_results["hosts"]),
            "system",
            "systems",
            standard_user=session_data["standard_user"],
        )
        finding.evidence_table = EvidenceTable(
            "The following systems had indicated local administrator access:",
            ("Host",),
            [(host,) for host in local_admin_results["hosts"]],
        )
        finding.evidence_in_commentary = True

        findings.append(finding)

    if local_admin_results["domain_controllers"]:

        finding = load_finding("local_admin", "LA-002")
        finding.affected_assets.extend(local_admin_results["domain_controllers"])
        finding.show_affected_assets = False
        controller_count = len(local_admin_results["domain_controllers"])
        format_counted_commentary(
            finding,
            controller_count,
            "DC",
            "DCs",
            standard_user=session_data["standard_user"],
        )
        finding.evidence_table = EvidenceTable(
            "The following table summarises indicated administrative access to DCs:",
            ("Domain Controller",),
            [(controller,) for controller in local_admin_results["domain_controllers"]],
        )
        finding.evidence_in_commentary = True

        findings.append(finding)

    for finding in findings:
        finding.commentary_note_after_evidence = True
        affected = (
            local_admin_results["hosts"] if finding.id == "LA-001"
            else local_admin_results["domain_controllers"]
        )
        names = {f"local-admin-{host}" for host in affected}
        for record in evidence:
            if record.name not in names:
                continue
            lines = record.stdout.splitlines()
            target = next((line[8:] for line in lines if line.startswith("Target: ")), "")
            result = next((line[8:] for line in lines if line.startswith("Result: ")), "")
            if (
                not target
                or not result.startswith("ADMIN$ share connection succeeded")
                or record.stderr
            ):
                finding.screenshot_steps.append(ScreenshotStep(
                    "Local administrator access", format_check_evidence(record),
                    (r"^Result: ADMIN\$ share connection succeeded",),
                ))
                continue
            finding.screenshot_steps.append(ScreenshotStep(
                "Local administrator access",
                format_check_evidence(record),
                (r"^Result: ADMIN\$ share connection succeeded",),
                new_card=True,
            ))
        if finding.screenshot_steps:
            sample = next(
                (step for step in finding.screenshot_steps
                 if "Result: ADMIN$ share connection succeeded" in step.output),
                finding.screenshot_steps[0],
            )
            output = sample.output
            if std_pass:
                output = output.replace(std_pass, "[REDACTED]")
            if len(affected) > 1:
                remaining = len(affected) - 1
                output += (
                    f"\n(+{remaining} more affected "
                    f"{count_form(remaining, 'system', 'systems')})"
                )
            finding.commentary_evidence_intro = "A captured SMB access-check result was:"
            finding.commentary_excerpts.append(CommentaryExcerpt("", output, "text"))
    record_findings(findings)

def run_password_policy_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute password policy assessment checks.

    This check authenticates using a valid domain account and retrieves the
    default domain password policy. Configuration settings are assessed
    against common Active Directory security practices and the results are 
    displayed in tabular format.

    Assessed settings include password length, password history, complexity
    requirements, account lockout configuration, and minimum password age.
    """

    session_data = require_session()

    print_section("Password Policy")

    if std_pass is None:
        std_pass = authenticate_standard_user()

    with capture_check_evidence() as policy_evidence, progress("Retrieving password policy..."):

        password_policy = password_policy_check(
            session_data["dc_ip"],
            session_data["standard_user"],
            std_pass,
        )

    assessment = password_policy_assessment(password_policy)

    table = Table()

    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")
    table.add_column("Assessment", style="yellow")

    settings = (
        ("Minimum Length", "minimum_length"),
        ("Password History", "password_history"),
        ("Minimum Age", "minimum_age"),
        ("Complexity", "complexity"),
        ("Observation Window", "observation_window"),
        ("Lockout Threshold", "lockout_threshold"),
        ("Lockout Duration", "lockout_duration"),
    )
    for label, key in settings:
        table.add_row(label, password_policy[key], assessment[key])

    console.print(table)

    fine_grained: list[FineGrainedPolicy] = []
    fgpp_incomplete = None
    fgpp_skipped = False
    da_pass = ""
    resultant_checked = False
    resultant_dn = None
    resultant_pso: FineGrainedPolicy | None = None
    console.print()
    batch_da = domain_admin_available()
    assess_fgpp = batch_da if batch_da is not None else typer.confirm(
        "Assess fine-grained password policies using Domain Administrator credentials?",
        default=False,
    )
    if assess_fgpp:
        console.print()
        da_user, da_pass = authenticate_domain_admin()
        try:
            with capture_check_evidence() as fgpp_evidence, progress(
                "Retrieving fine-grained password policies..."
            ):
                fine_grained, fgpp_incomplete = fine_grained_password_policies(
                    session_data["dc_ip"], da_user, da_pass
                )
            policy_evidence.extend(fgpp_evidence)
        except CheckExecutionError as exc:
            fgpp_incomplete = str(exc)
        resultant_evidence = []
        try:
            with capture_check_evidence() as resultant_evidence, progress(
                "Checking the Standard User's effective password policy..."
            ):
                resultant_dn = resultant_password_policy(
                    session_data["dc_ip"], da_user, da_pass, session_data["standard_user"]
                )
            resultant_checked = True
            if resultant_dn:
                name = resultant_policy_name(
                    session_data["dc_ip"], da_user, da_pass, resultant_dn
                )
                matches = [pso for pso in fine_grained if pso.name.casefold() == name.casefold()]
                if len(matches) != 1:
                    raise CheckExecutionError(
                        "password-policy-resultant", [],
                        stderr="The resultant policy settings could not be uniquely matched "
                        "to the enumerated fine-grained policies.",
                    )
                resultant_pso = matches[0]
        except CheckExecutionError as exc:
            record_incomplete("pass-pol", session_data["dc_ip"], str(exc))
        finally:
            policy_evidence.extend(resultant_evidence)
    else:
        fgpp_skipped = True
        record_incomplete(
            "pass-pol", session_data["dc_ip"],
            "Fine-grained password policies were not assessed.",
            notify=False,
        )

    if fgpp_incomplete:
        record_incomplete("pass-pol", session_data["dc_ip"], fgpp_incomplete)

    if fine_grained:
        for pso in fine_grained:
            pso_assessment = password_policy_assessment(pso.settings)
            unknown_pso = [
                setting.replace("_", " ") for setting, status in pso_assessment.items()
                if status == UNKNOWN
            ]
            if unknown_pso:
                record_incomplete(
                    "pass-pol", session_data["dc_ip"],
                    f"Could not assess settings in fine-grained policy {pso.name}: "
                    + ", ".join(unknown_pso) + ". See password-policy-fine-grained.txt evidence.",
                )
            pso_table = Table(title=Text(f"Fine-Grained Password Policy: {pso.name}"))
            pso_table.add_column("Setting", style="cyan")
            pso_table.add_column("Value", style="green")
            pso_table.add_column("Assessment", style="yellow")
            for label, key in (*settings, ("Reversible Encryption", "reversible_encryption")):
                status = pso_assessment[key]
                if key == "minimum_age" and pso.settings[key].lower() == "0 days":
                    status = "[red]✗ Too Short[/red]"
                pso_table.add_row(label, pso.settings[key], status)
            pso_table.add_row(
                "Applies To",
                object_text(pso.applies_to) if pso.applies_to else (
                    "Not reported" if pso.assignments_seen else "Unknown"
                ),
                "",
            )
            pso_table.add_row("Precedence", pso.precedence or "Unknown", "")
            console.print(pso_table)

    if not fgpp_skipped:
        user = session_data["standard_user"]
        if not resultant_checked:
            message = (
                f"Could not determine the effective password policy for Standard User '{user}'."
            )
        elif not resultant_dn:
            message = (
                f"No msDS-ResultantPSO attribute was returned for Standard User '{user}'; "
                "the default domain password policy is used for this assessment."
            )
        elif resultant_pso:
            message = (
                f"Fine-grained password policy '{resultant_pso.name}' is the effective "
                f"password policy for Standard User '{user}'."
            )
        else:
            message = (
                f"Standard User '{user}' has resultant fine-grained policy '{resultant_dn}', "
                "but its settings could not be matched."
            )
        console.print(Text.assemble(("[!] ", "yellow"), message))

    unknown = [
        setting.replace("_", " ")
        for setting, status in assessment.items()
        if status == UNKNOWN
    ]
    if unknown:
        if fgpp_skipped:
            console.print()
        details = password_policy.get("lockout_duration_error")
        record_incomplete(
            "pass-pol",
            session_data["dc_ip"],
            "Could not assess: " + ", ".join(unknown)
            + ". See password-policy.txt evidence."
            + (f" Lockout duration lookup: {details}." if details else ""),
        )

    weak_settings = [
        setting for setting, status in assessment.items()
        if status.startswith("[red]")
    ]
    if not weak_settings and not any(
        status.startswith("[red]")
        for pso in fine_grained
        if pso.applies_to or pso is resultant_pso
        for status in password_policy_assessment(pso.settings).values()
    ):
        return

    finding = load_finding("password_policy", "PASS-001")
    definitions = load_finding_definition("password_policy", "PASS-001")["settings"]
    remediation: list[str] = []
    references: list[str] = []

    def prose_value(value: str) -> str:
        tokens = value.split()
        formatted = []
        for index, token in enumerate(tokens):
            if token.isdecimal() and 1 <= int(token) <= 9:
                token = count_text(int(token))
            elif (
                index and tokens[index - 1].isdecimal()
                and token.lower() in {"days", "hours", "minutes"}
            ):
                token = count_form(int(tokens[index - 1]), token[:-1], token)
            formatted.append(token)
        return " ".join(formatted)

    def describe_setting(
        setting: str, values: dict[str, str], *, fine_grained: bool = False
    ) -> str:
        definition_key = (
            "lockout_disabled"
            if setting == "lockout_threshold" and int(values[setting]) == 0
            else setting
        )
        content = definitions[definition_key]
        value = values[setting]
        format_values = {
            "value": "zero days" if setting == "minimum_age" and value.lower() == "none"
            else value if setting == "minimum_length"
            else prose_value(value)
        }
        if setting == "minimum_age":
            age_minutes = duration_to_minutes(value)
            if age_minutes is not None:
                age_days, remaining_minutes = divmod(age_minutes, 1440)
                if age_minutes == 0:
                    format_values["value"] = "zero days"
                elif age_days == 0:
                    format_values["value"] = "less than one day"
                elif remaining_minutes:
                    format_values["value"] = (
                        f"{count_form(age_days, 'day', 'days')} and less than one day"
                    )
                else:
                    format_values["value"] = count_form(age_days, "day", "days")
        if setting == "minimum_length":
            format_values["character_word"] = count_form(int(value), "character", "characters")
        elif setting == "password_history":
            format_values["password_word"] = count_form(int(value), "password", "passwords")
        elif setting == "minimum_age":
            history = values["password_history"]
            no_delay = value.lower() in {"none", "not set"} or duration_to_minutes(value) == 0
            delay_context = (
                ", allowing users to change their password again immediately."
                if no_delay else
                ", allowing users to change their password again after this short delay."
            )
            if history.isdecimal() and int(history) > 0:
                format_values["history_context"] = (
                    delay_context
                    + f" Although the policy remembered {prose_value(history)} previous "
                    f"{count_form(int(history), 'password', 'passwords')}, users could repeatedly "
                    "change their password until an earlier password was no longer in the history "
                    "and could be reused. This is known as password cycling and weakens the "
                    "history control."
                )
            elif history.isdecimal():
                format_values["history_context"] = (
                    delay_context + " As the policy did not retain previous passwords, "
                    "password history did not prevent reuse."
                )
            else:
                format_values["history_context"] = (
                    delay_context
                    + " If password history is enforced, users could repeatedly change their "
                    "password until an earlier password was no longer in the history and could "
                    "be reused. This is known as password cycling. The password history setting "
                    "was unknown."
                )
        remediation.append("- " + content["remediation"])
        references.extend(content["references"])
        if fine_grained and setting == "observation_window" and value.lower() == "0 minutes":
            return (
                "- The lockout observation window was less than one minute, "
                "which may allow failed attempts to be reset quickly. This window controls "
                "how long must pass without a failed attempt before the failed-attempt "
                "counter is reset."
            )
        template = content["commentary"]
        if not isinstance(template, str):
            raise ValueError(f"Invalid commentary for password policy setting '{definition_key}'.")
        return "- " + template.format(**format_values)

    def inline_code(value: str) -> str:
        for secret in (std_pass, da_pass):
            if secret:
                value = value.replace(secret, "[REDACTED]")
        value = value.replace("\r", " ").replace("\n", " ")
        fence = "`" * (max((len(match) for match in re.findall(r"`+", value)), default=0) + 1)
        padding = " " if value.startswith("`") or value.endswith("`") else ""
        return f"{fence}{padding}{value}{padding}{fence}"

    commentary = [finding.commentary.format(
        operator=inline_code(session_data["standard_user"]),
    ).strip()]
    show_fgpp_method = assess_fgpp and bool(
        fine_grained or fgpp_incomplete or resultant_dn or not resultant_checked
    )
    if show_fgpp_method:
        commentary.append(
            f"Domain Administrator credentials for {inline_code(da_user)} were also used "
            "to query fine-grained password policies (FGPPs), their reported assignments, "
            "and the testing account's resultant policy."
        )
    if weak_settings:
        commentary.append(
            "The default domain policy contained the following "
            + count_form(len(weak_settings), "setting", "settings")
            + " that " + count_form(len(weak_settings), "does", "do")
            + " not align with best security practices:\n\n"
            + "\n".join(describe_setting(setting, password_policy) for setting in weak_settings)
        )

    resultant_detail = ""
    resultant_context: FineGrainedPolicy | None = None
    if resultant_checked and (fine_grained or resultant_dn):
        user = session_data["standard_user"].replace("`", "\\`")
        if not resultant_dn:
            resultant_detail = (
                f"No `msDS-ResultantPSO` attribute was returned for testing account `{user}`, "
                "indicating that the default domain password policy applied to that account."
            )
            if any(pso.applies_to for pso in fine_grained):
                resultant_detail += (
                    " If a fine-grained policy is expected for this account, the absence of "
                    "a resultant policy warrants investigation."
                )
            resultant_context = next(
                (pso for pso in fine_grained if not pso.applies_to),
                fine_grained[0] if fine_grained else None,
            )
        elif resultant_pso:
            resultant_context = resultant_pso
        else:
            dn = resultant_dn.replace("`", "\\`")
            resultant_detail = (
                f"Testing account `{user}` had resultant fine-grained policy `{dn}`, "
                "but its settings could not be matched to the assessed policies."
            )
    if resultant_detail and resultant_context is None:
        commentary.append(resultant_detail)

    weak_fine_grained = False
    for pso in fine_grained:
        pso_assessment = password_policy_assessment(pso.settings)
        pso_weak = [
            setting for setting, status in pso_assessment.items()
            if status.startswith("[red]")
        ]
        name = pso.name.replace("`", "\\`")
        assignment = ", ".join(
            f"`{entry.replace('`', chr(92) + '`')}`" for entry in pso.applies_to
        )
        if pso is resultant_pso:
            details = (
                f"A fine-grained password policy (FGPP) named `{name}` was the resultant policy "
                f"for testing account `{user}`"
            )
            if pso.applies_to:
                details += f", with reported assignments to {assignment}."
            elif pso.assignments_seen:
                details += ", although no assigned users or groups were reported."
            else:
                details += ", although its assignments could not be verified."
        elif pso.applies_to:
            details = (
                f"Fine-grained password policy `{name}` was reported as applying to {assignment}."
            )
        elif pso.assignments_seen:
            details = f"No assigned users or groups were reported for fine-grained policy `{name}`."
        else:
            details = f"Assignments for fine-grained policy `{name}` could not be verified."
        improvements = [
            setting for setting in weak_settings
            if pso_assessment[setting].startswith("[green]")
        ]
        if not pso.applies_to and pso is not resultant_pso:
            details += " The policy was therefore not identified as applying to standard users"
            if weak_settings:
                details += (
                    " and cannot be considered to address the identified default-policy "
                    + count_form(len(weak_settings), "weakness", "weaknesses")
                )
            details += "."
        elif improvements:
            improved_values = [
                f"{setting.replace('_', ' ')} ("
                + ("at least " if setting == "minimum_age" else "")
                + (pso.settings[setting] if setting == "minimum_length"
                   else prose_value(pso.settings[setting]))
                + (" characters)" if setting == "minimum_length" else ")")
                for setting in improvements
            ]
            summary = (
                ", ".join(improved_values[:-1]) + " and " + improved_values[-1]
                if len(improved_values) > 1 else improved_values[0]
            )
            details += (
                f" Compared with the default policy, it met the assessment baseline for {summary}, "
                "so these settings address the corresponding default-policy weaknesses "
                "for accounts governed by this policy."
            )
        elif weak_settings:
            details += (
                " However, the assessed settings did not confirm that this policy addresses any of "
                "the identified default-policy weaknesses."
            )
        if pso is resultant_context and resultant_detail:
            details += " " + resultant_detail
        if (pso.applies_to or pso is resultant_pso) and pso_weak:
            weak_fine_grained = True
            details += (
                "\n\nThe policy contained the following "
                + count_form(len(pso_weak), "setting", "settings")
                + " that may not align with common security practices:\n\n"
                + "\n".join(
                    describe_setting(setting, pso.settings, fine_grained=True)
                    for setting in pso_weak
                )
            )
        commentary.append(details)

    notes: list[str] = []
    if fine_grained:
        notes.append(
            "Reported assignments alone do not establish the effective policy for every "
            "account, as direct assignments, group membership, and policy precedence "
            "can affect the resultant policy."
        )
        references.append(
            "[Microsoft - Configure fine grained password policies for Active Directory Domain Services]"
            "(https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/"
            "get-started/adac/fine-grained-password-policies)"
        )
    if fgpp_incomplete or fgpp_skipped:
        notes.append(
            "Fine-grained password policies were not fully assessed, so effective "
            "settings for individual accounts may differ from the default domain policy."
        )
    if not fgpp_skipped and not resultant_checked:
        notes.append(
            "The resultant password policy for the testing account could not be determined."
        )

    for record in policy_evidence:
        diagnostics = [
            line for line in record.stdout.splitlines() if line.startswith("Error:")
        ]
        if record.stderr.strip():
            diagnostics.append(record.stderr.strip())
        if diagnostics:
            notes.append(
                f"LDAP enumeration also reported: {inline_code(' '.join(diagnostics))}."
            )

    narrative_count = 2 if show_fgpp_method else 1
    finding.commentary = "\n\n".join(commentary[:narrative_count])
    finding.commentary_after_excerpts = "\n\n".join(commentary[narrative_count:])
    finding.commentary_note = " ".join(notes)
    finding.commentary_note_after_evidence = True
    policy_scope = "default domain password policy"
    if weak_fine_grained:
        policy_scope = (
            "default domain and affected fine-grained password policies"
            if weak_settings else "affected fine-grained password policies"
        )
    remediation_intro = (
        f"Review the {policy_scope} against organisational requirements "
        "and the controls in place:"
    )
    validation = (
        "Test proposed changes, verify the resultant policy for affected accounts, "
        "and communicate changes to users and service owners."
        if fine_grained else
        "Test proposed changes and communicate them to affected users and service owners."
    )
    finding.remediation = (
        remediation_intro + "\n\n" + "\n".join(dict.fromkeys(remediation))
        + "\n- " + validation
    )
    finding.references = list(dict.fromkeys(references))
    def screenshot_text(value: str) -> str:
        if value == UNKNOWN:
            return "Unknown"
        for secret in (std_pass, da_pass):
            if secret:
                value = value.replace(secret, "[REDACTED]")
        return ascii(value)[1:-1]

    def policy_screenshot(
        title: str, values: dict[str, str],
        *, pso: FineGrainedPolicy | None = None,
    ) -> ScreenshotStep:
        policy_settings = (
            (*settings, ("Reversible Encryption", "reversible_encryption")) if pso else settings
        )
        statuses = password_policy_assessment(values)
        lines = [
            f"Target: {screenshot_text(session_data['dc_ip'])}",
            "Source: Authenticated LDAP query",
            "",
        ]
        if pso and fgpp_incomplete:
            lines.append("Policy enumeration: Incomplete")
        highlights: list[str] = []
        for label, key in policy_settings:
            value = screenshot_text(values[key])
            if key == "minimum_length" and values[key].isdecimal():
                value += " characters"
            elif key == "password_history" and values[key].isdecimal():
                value += " passwords"
            elif key == "lockout_threshold" and values[key].isdecimal():
                value += " (lockout disabled)" if int(values[key]) == 0 else " attempts"
            if key in {"lockout_duration", "observation_window"} and (
                values["lockout_threshold"].isdecimal()
                and int(values["lockout_threshold"]) == 0
            ):
                value += " (not applicable while lockout is disabled)"
            lines.append(f"{label}: {value}")
            if statuses[key].startswith("[red]") and (
                pso is None or pso.applies_to or pso is resultant_pso
            ):
                highlights.append(r"^" + re.escape(label) + r": (?P<hl>.+)$")
        if pso:
            lines.append(f"Precedence: {screenshot_text(pso.precedence or 'Unknown')}")
            if pso.applies_to:
                label = (
                    "Reported assignments" if pso.assignments_seen
                    else "Reported assignments (incomplete)"
                )
                lines.append(f"{label}: " + ", ".join(screenshot_text(entry) for entry in pso.applies_to))
                highlights.append(r"^" + re.escape(label) + r": (?P<hl>.+)$")
                lines.append("Assignments do not establish the effective policy for every account.")
            else:
                lines.append("Assignments: " + ("None reported" if pso.assignments_seen else "Unknown"))
            if pso is resultant_pso:
                lines.append(
                    "Resultant policy for testing account: "
                    + screenshot_text(session_data["standard_user"])
                )
        return ScreenshotStep(
            title, "\n".join(lines), tuple(highlights),
            new_card=True, wide=True, wrap=False,
        )

    if any(record.name == "password-policy" for record in policy_evidence):
        finding.screenshot_steps.append(policy_screenshot(
            "Default password policy", password_policy,
        ))
    if any(record.name == "password-policy-fine-grained" for record in policy_evidence):
        for pso in fine_grained:
            finding.screenshot_steps.append(policy_screenshot(
                f"Fine-grained password policy: {screenshot_text(pso.name)}", pso.settings, pso=pso,
            ))
        if not fine_grained and fgpp_incomplete:
            finding.screenshot_steps.append(ScreenshotStep(
                "Fine-grained password policies",
                f"Target: {screenshot_text(session_data['dc_ip'])}\n"
                "Source: Authenticated LDAP query\n\n"
                "No policies available to display; enumeration was incomplete.",
                new_card=True, wide=True, wrap=False,
            ))
    if finding.screenshot_steps:
        limit = 6 if finding.screenshot_steps[0].title == "Default password policy" else 5
        for index, step in enumerate(finding.screenshot_steps[:limit]):
            if step.title == "Default password policy":
                introduction = (
                    "The following summaries show the captured LDAP policy results "
                    "for the Default Password Policy:"
                )
            elif step.title == "Fine-grained password policies":
                introduction = (
                    "The following summary shows the captured LDAP policy results "
                    "for fine-grained password policies:"
                )
            elif index == 0:
                introduction = (
                    "The following summaries show the captured LDAP policy results "
                    f"for the {step.title.removeprefix('Fine-grained password policy: ')} FGPP:"
                )
            else:
                introduction = (
                    f"Similarly, for the "
                    f"{step.title.removeprefix('Fine-grained password policy: ')} FGPP:"
                )
            table = None
            output = step.output
            if step.title != "Fine-grained password policies":
                rows = []
                for line in step.output.splitlines():
                    if not line or line.startswith(("Target: ", "Source: ")):
                        continue
                    label, separator, value = line.partition(": ")
                    if separator:
                        rows.append((label, value))
                    else:
                        rows.append(("Status", line))
                if rows:
                    table = EvidenceTable("", ("Setting", "Value"), rows)
                    output = ""
            finding.commentary_excerpts.append(
                CommentaryExcerpt(introduction, output, "text", table)
            )
        omitted = len(finding.screenshot_steps) - limit
        if omitted > 0:
            finding.commentary_excerpts.append(CommentaryExcerpt(
                f"The remaining {count_text(omitted)} "
                f"{count_form(omitted, 'policy is', 'policies are')} discussed below."
            ))
    record_findings([finding])

def _password_account_groups(
    check: str,
    dc_ip: str,
    username: str,
    password: str,
    accounts: list[str],
    findings: list[Finding],
) -> dict[str, list[str]] | None:
    if not accounts:
        return {}
    try:
        with progress("Checking affected accounts for privileged group membership..."):
            groups = get_account_privileged_groups(
                dc_ip, username, password, accounts
            )
    except CheckExecutionError as exc:
        record_incomplete(f"{check} privileged membership", "", str(exc))
        groups = None

    if groups:
        accounts.sort(key=lambda account: not groups.get(account.casefold()))

    for finding in findings:
        if finding.evidence_table is None:
            raise RuntimeError(f"Missing account evidence table for {finding.id}")
        show_groups = groups is None or bool(groups)
        columns: tuple[str, ...] = ("Enabled Account",)
        if show_groups:
            columns += ("Privileged Group",)
        rows: list[tuple[str, ...]] = []
        for account in accounts:
            row: tuple[str, ...] = (account,)
            if show_groups:
                membership = (
                    "Unknown" if groups is None
                    else ", ".join(groups.get(account.casefold(), [])) or "-"
                )
                row += (membership,)
            rows.append(row)
        finding.evidence_table = EvidenceTable(
            finding.evidence_table.introduction,
            columns,
            rows,
            list_pairs=True,
        )
        finding.evidence.clear()
        finding.evidence_in_commentary = True
        if groups is None:
            finding.commentary_note = (
                finding.commentary_note.rstrip()
                + " Privileged group membership could not be verified; "
                "the affected accounts are still listed."
            )
    return groups


def _password_account_screenshot(
    finding: Finding, record_name: str, title: str, status: str,
    evidence: list[CheckEvidence], dc_ip: str, password: str,
) -> None:
    record = next((item for item in evidence if item.name == record_name), None)
    if record is None or finding.evidence_table is None:
        return
    table = finding.evidence_table
    limit = min(table.display_limit or 5, 5)
    rows = table.rows[:limit]
    omitted = len(table.rows) - len(rows)

    def safe(value: str) -> str:
        return value.replace(password, "[REDACTED]") if password else value

    def code(value: str) -> str:
        value = safe(value)
        fence = "`" * (max((len(m) for m in re.findall(r"`+", value)), default=0) + 1)
        padding = " " if value.startswith("`") or value.endswith("`") else ""
        return f"{fence}{padding}{value}{padding}{fence}"

    lines = [
        f"Target: {escape_evidence_value(safe(dc_ip))}",
        "Source: authenticated LDAP account search",
        f"Result: {status}",
    ]
    for row in rows:
        lines.extend(("", f"Account: {escape_evidence_value(safe(row[0]))}"))
        if len(row) > 1:
            lines.append(f"  Privileged groups: {escape_evidence_value(safe(row[1]))}")
    if omitted:
        lines.append(f"(+{omitted} more {count_form(omitted, 'account', 'accounts')})")
    diagnostics = [
        line for line in record.stdout.splitlines() if line.startswith("Error:")
    ]
    if record.stderr:
        diagnostics.append(record.stderr.strip())
    if diagnostics:
        finding.commentary_note = (
            finding.commentary_note.rstrip()
            + f"\n\nLDAP enumeration also reported: {code(' '.join(diagnostics))}."
        )
    finding.commentary_note_after_evidence = True
    finding.screenshot_steps.append(ScreenshotStep(
        title, "\n".join(lines),
        highlights=(
            r"^Result: (?P<hl>.+)$", r"^Account: (?P<hl>.+)$",
            r"^  Privileged groups: (?P<hl>(?!(?:-|Unknown)$).+)$",
        ),
        new_card=True, wide=True, wrap=False,
    ))


def run_password_not_required_checks(
    std_pass: str | None = None,
) -> None:
    """
    Identify enabled accounts with the PASSWD_NOTREQD flag set.

    The check reviews enabled accounts separately from the domain password
    policy configuration check.
    """

    session_data = require_session()

    print_section("Password Not Required Accounts")

    if std_pass is None:
        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress("Checking accounts with PASSWD_NOTREQD..."):
        results, findings = password_not_required_check(
            session_data["dc_ip"],
            session_data["standard_user"],
            std_pass,
            session_data["domain"],
        )

    groups = _password_account_groups(
        "Password not required", session_data["dc_ip"], session_data["standard_user"],
        std_pass, results["accounts"], findings,
    )
    console.print(account_group_table(
        results["accounts"], groups,
        account_heading="Enabled Account", status="PASSWD_NOTREQD set",
    ))

    for finding in findings:
        _password_account_screenshot(
            finding, "password-not-required", "Accounts with PASSWD_NOTREQD",
            "PASSWD_NOTREQD set", evidence, session_data["dc_ip"], std_pass,
        )
    record_findings(findings)

def run_maq_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute Machine Account Quota assessment checks.

    This check evaluates the Active Directory Machine Account Quota (MAQ) 
    configuration and determines whether authenticated users can create machine
    accounts within the domain.

    Findings are generated when machine account creation is permitted for 
    unprivileged users.
    """

    session_data = require_session()

    print_section("Machine Account Quota")

    if std_pass is None:
        std_pass = authenticate_standard_user()

    tracker = Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
        BarColumn(), MofNCompleteColumn(), console=console, transient=True,
    )
    task = tracker.add_task("1/5 Querying MAQ", total=5)
    step_labels = {
        1: "Querying MAQ",
        2: "Creating a machine account",
        3: "Authenticating as the machine account via SMB",
        4: "Removing the machine account as standard user",
        5: "Removing the machine account as Domain Administrator",
    }

    def show_step(step: int) -> None:
        tracker.update(
            task, description=f"{step}/5 {step_labels[step]}", completed=step - 1, refresh=True
        )

    maq_results = None
    progress_finished = False
    admin_cleanup_attempted = False
    da_pass = None
    try:
        with capture_check_evidence() as evidence, tracker:
            maq_results = maq_check(
                session_data["dc_ip"],
                session_data["standard_user"],
                std_pass,
                show_step,
            )
            if maq_results["cleanup_method"] == "Domain Admin Required":
                tracker.update(task, completed=4, refresh=True)
            else:
                tracker.update(
                    task, completed=5, description="MAQ checks complete (remaining steps skipped)",
                    refresh=True,
                )
        progress_finished = True
    finally:
        if (not progress_finished and maq_results is not None
                and maq_results["cleanup_method"] == "Domain Admin Required"):
            warn_test_artifact_remaining(
                "machine account", f"{maq_results['machine_name']}$", "maq-create-machine",
            )

    table = Table()

    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")

    maq_value = maq_results["machine_account_quota"]
    maq = int(maq_value)
    maq_color = (
        "red"
        if str(maq_value).isdecimal() and int(maq_value) > 0
        else "green"
    )

    table.add_row(
        "Machine Account Quota",
        f"[{maq_color}]{maq_value}[/{maq_color}]",
    )

    table.add_row(
        "Linked Policy Assignment",
        maq_results["machine_join_group"],
    )

    table.add_row(
        "Machine Creation",
        (
            "[red]✗ Allowed[/red]" if maq_results["machine_created"]
            else "[dim]Not tested[/dim]" if int(maq_value) == 0
            else "[green]✓ Denied[/green]"
        ),
    )

    if maq_results["cleanup_method"] == "Domain Admin Required":
        cleanup_decided = False
        try:
            console.print("Standard user cleanup failed.", markup=False)
            batch_da = domain_admin_available()
            retry_cleanup = batch_da if batch_da is not None else typer.confirm(
                "Retry machine account cleanup using Domain Administrator credentials?",
                default=True,
            )
            console.print()

            if retry_cleanup:
                admin_cleanup_attempted = True
                da_user, da_pass = authenticate_domain_admin()
                with capture_check_evidence() as cleanup_evidence, tracker:
                    show_step(5)
                    try:
                        maq_results["machine_deleted"] = delete_machine_account(
                            "maq-delete-machine-da", session_data["dc_ip"],
                            session_data["domain"], da_user, da_pass,
                            maq_results["machine_name"],
                        )
                    except CheckExecutionError as exc:
                        record_incomplete("MAQ administrator cleanup", session_data["dc_ip"],
                                          str(exc), notify=False)
                    tracker.update(task, completed=5, refresh=True)
                evidence.extend(cleanup_evidence)
            maq_results["cleanup_method"] = (
                "Domain Administrator" if maq_results["machine_deleted"]
                else "Manual Intervention Required"
            )
            cleanup_decided = True
        finally:
            if not cleanup_decided and not maq_results["machine_deleted"]:
                warn_test_artifact_remaining(
                    "machine account", f"{maq_results['machine_name']}$",
                    "maq-create-machine",
                )

    table.add_row("Machine Cleanup", maq_results["cleanup_method"])

    console.print(table)
    generated_findings = []

    if maq > 0:

        finding = load_finding("maq", "MAQ-001")
        if maq_results["machine_created"]:
            finding.title = "Machine Account Creation by Standard User"
        finding.commentary_note_after_evidence = True
        finding.evidence_in_commentary = True
        finding.show_evidence_heading = False

        def captured_maq_output(name: str) -> str:
            record = next((item for item in evidence if item.name == name), None)
            if record is None:
                return ""
            lines = [
                line for line in record.stdout.splitlines()
                if line.startswith((
                    "Target: ", "Method: ", "Account: ", "LDAP result: ", "Result: ",
                    "Error: ", "Diagnostic: ",
                ))
            ]
            output = "\n".join(lines)
            for secret in (std_pass, maq_results.get("machine_password"), da_pass):
                if secret:
                    output = output.replace(secret, "[REDACTED]")
            return output

        ldap = (
            "`LDAPConnection` ([source]"
            "(https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py))"
        )
        smb = (
            "`SMBConnection` ([source]"
            "(https://github.com/fortra/impacket/blob/master/impacket/smbconnection.py))"
        )
        operator = escape_evidence_value(session_data["standard_user"])
        dc = escape_evidence_value(session_data["dc_ip"])
        machine = escape_evidence_value(f"{maq_results['machine_name']}$")
        finding.commentary_excerpts = [
            CommentaryExcerpt(
                f"First, the standard user account `{operator}` queried "
                f"`ms-DS-MachineAccountQuota` on domain controller `{dc}` using Impacket's "
                f"{ldap} over Lightweight Directory Access Protocol (LDAP). The quota "
                f"was configured as `{maq}`:",
                f"Target DC: {session_data['dc_ip']}\n"
                "Method: authenticated LDAP query\n"
                f"ms-DS-MachineAccountQuota: {maq_value}",
                "text",
            )
        ]
        if maq_results["machine_created"]:
            creation_text = (
                f"Then, the standard user account `{operator}` created the machine account "
                f"`{machine}` over LDAP:"
            )
        else:
            creation_text = (
                f"Then, creation of the test machine account `{machine}` using the standard "
                "user account over LDAP was not confirmed. Machine authentication "
                "was not attempted:"
            )
        finding.commentary_excerpts.append(CommentaryExcerpt(
            creation_text, captured_maq_output("maq-create-machine"), "text",
        ))

        if maq_results["machine_created"]:
            if maq_results["machine_authenticated"]:
                authentication_text = (
                    f"Next, the machine account `{machine}` authenticated successfully over "
                    f"Server Message Block (SMB) using Impacket's {smb}:"
                )
            else:
                authentication_text = (
                    f"Next, authentication as `{machine}` over Server Message Block (SMB) "
                    f"using Impacket's {smb} was attempted but not confirmed:"
                )
            finding.commentary_excerpts.append(CommentaryExcerpt(
                authentication_text, captured_maq_output("maq-auth-machine"), "text",
            ))

            if maq_results["cleanup_method"] == "Standard User":
                cleanup_text = (
                    "Finally, the machine account was removed using the standard user "
                    "account over LDAP:"
                )
            else:
                cleanup_record = next(
                    (item for item in evidence if item.name == "maq-delete-machine"), None
                )
                denied = cleanup_record is not None and bool(re.search(
                    r"(?im)^LDAP result:\s*insufficientAccessRights(?:\s*\(50\))?\s*$",
                    cleanup_record.stdout,
                ))
                cleanup_text = (
                    "Removal of the machine account using the standard user account over LDAP "
                    "could not be achieved due to insufficient permissions:"
                    if denied else
                    "Removal of the machine account using the standard user account "
                    "over LDAP was not confirmed:"
                )
            finding.commentary_excerpts.append(CommentaryExcerpt(
                cleanup_text, captured_maq_output("maq-delete-machine"), "text",
            ))
            if admin_cleanup_attempted or maq_results["cleanup_method"] == "Domain Administrator":
                if maq_results["machine_deleted"]:
                    admin_text = (
                        "Therefore, the machine account was removed using a Domain Administrator "
                        "account over LDAP:"
                    )
                else:
                    admin_text = (
                        "Removal using a Domain Administrator account over LDAP was not confirmed:"
                    )
                finding.commentary_excerpts.append(CommentaryExcerpt(
                    admin_text, captured_maq_output("maq-delete-machine-da"), "text",
                ))
            if not maq_results["machine_deleted"]:
                finding.commentary_excerpts.append(CommentaryExcerpt(
                    f"Manual verification and cleanup of `{machine}` are required."
                ))
        for excerpt in finding.commentary_excerpts:
            if not excerpt.output and excerpt.introduction.endswith(":"):
                excerpt.introduction = excerpt.introduction[:-1] + "."

        generated_findings.append(finding)

    if generated_findings and evidence:
        print_section("Machine Account Quota - Probe Evidence")
        console.print(f"Target DC: {session_data['dc_ip']}", markup=False, highlight=False)
        screenshot_steps: list[ScreenshotStep] = []
        titles = {
            "maq": "1. Checking MAQ",
            "maq-policy": "1. Checking MAQ",
            "maq-create-machine": "2. Creating a machine account",
            "maq-auth-machine": "3. Authenticating as the machine account via SMB",
            "maq-delete-machine": "4. Removing the machine account as standard user",
            "maq-delete-machine-da": "5. Removing the machine account as Domain Administrator",
        }
        previous_title = None
        for record in evidence:
            if record.name == "maq-computer-containers":
                continue
            title = titles.get(record.name, record.name)
            if title != previous_title:
                console.print()
                console.print(Text(title, style="bold cyan"))
            excerpt = None
            if record.name == "maq":
                excerpt = (
                    "Method: authenticated LDAP query\n"
                    f"ms-DS-MachineAccountQuota: {maq_value}"
                )
            elif record.name in titles:
                excerpt = "\n".join(
                    line for line in record.stdout.splitlines()
                    if not line.startswith(("Target: ", "Distinguished name: "))
                )
            output = format_check_evidence(record, excerpt)
            console.print(output, markup=False, highlight=False)
            if title == previous_title:
                screenshot_steps[-1].output += f"\n\n{output}"
            else:
                if not screenshot_steps:
                    output = f"Target DC: {session_data['dc_ip']}\n{output}"
                if std_pass:
                    output = output.replace(std_pass, "[REDACTED]")
                screenshot_steps.append(ScreenshotStep(
                    title, output,
                    wrap=title != "1. Checking MAQ",
                    highlights=(
                        r"^ms-DS-MachineAccountQuota: \d+$",
                        (
                            r"^Result: .+$" if record.name == "maq"
                            else r"^(?:LDAP )?Result: (?P<hl>.+)$"
                        ),
                        r"^Account: (?P<hl>.+)$",
                    ),
                ))
            previous_title = title
        for finding in generated_findings:
            finding.screenshot_steps.extend(screenshot_steps)

    record_findings(generated_findings)
    if maq_results["cleanup_method"] == "Manual Intervention Required":
        warn_test_artifact_remaining(
            "machine account", f"{maq_results['machine_name']}$", "maq-create-machine",
        )

def run_dns_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute Active Directory-integrated DNS assessment checks.

    This check determines whether authenticated domain users can create DNS 
    records within Active Directory-integrated DNS zones.

    A temporary DNS record is created and removed to verify whether excessive 
    DNS permissions have been granted to standard users.

    Findings are generated when unauthorised DNS record creation is permitted.
    """

    session_data = require_session()

    print_section("DNS Record Creation")

    if std_pass is None:
        std_pass = authenticate_standard_user()

    da_pass = None
    admin_cleanup_attempted = False
    with capture_check_evidence() as evidence, progress("Checking DNS permissions..."):

        dns_results, findings = (
            dns_record_creation_check(
                session_data["dc_ip"],
                session_data["domain"],
                session_data["standard_user"],
                std_pass,
            )
        )

    if (
        dns_results["cleanup_method"] == "Domain Admin Required"
        and domain_admin_available() is False
    ):
        dns_results["cleanup_method"] = "Manual Intervention Required"
        warn_test_artifact_remaining(
            "DNS record", dns_results["record_name"], "dns-record-create"
        )
        if findings:
            findings[0].evidence.append(
                f"Manual verification and cleanup of `{dns_results['record_name']}` are required."
            )
    elif dns_results["cleanup_method"] == "Domain Admin Required":

        try:
            console.print()
            da_user, da_pass = authenticate_domain_admin()
            admin_cleanup_attempted = True

            with capture_check_evidence() as cleanup_evidence:
                dns_results["record_deleted"] = cleanup_test_artifact(
                    "dns-record-remove-da",
                    [
                        "bloodyAD",
                        "-u", da_user,
                        "-p", da_pass,
                        "-d", session_data["domain"],
                        "--dc-ip", session_data["dc_ip"],
                        "remove",
                        "dnsRecord",
                        dns_results["record_name"].split(".")[0],
                        dns_results["record_ip"],
                    ],
                )
            evidence.extend(cleanup_evidence)
        except (ADKitError, KeyboardInterrupt):
            warn_test_artifact_remaining(
                "DNS record", dns_results["record_name"], "dns-record-create"
            )
            raise

        if dns_results["record_deleted"]:

            dns_results["cleanup_method"] = "Domain Administrator"

            if findings:

                findings[0].evidence.append(
                    "The temporary DNS record was removed using a Domain "
                    "Administrator account."
                )

        else:

            dns_results["cleanup_method"] = "Manual Intervention Required"
            warn_test_artifact_remaining(
                "DNS record", dns_results["record_name"], "dns-record-create"
            )

            if findings:

                findings[0].evidence.append(
                    "Removal using a Domain Administrator account was not confirmed; "
                    f"manual verification and cleanup of `{dns_results['record_name']}` "
                    "are required."
                )

    table = Table()

    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")

    table.add_row(
        "DNS Record Creation",
        (
            "[red]✗ Allowed[/red]"
            if dns_results["dns_record_creation"]
            else "[green]✓ Denied[/green]"
        ),
    )

    table.add_row("Record Cleanup", dns_results["cleanup_method"])

    console.print(table)
    if findings:
        def captured_output(name: str) -> str:
            record = next((item for item in evidence if item.name == name), None)
            if record is None:
                return ""
            output = format_check_evidence(record)
            for secret in (std_pass, da_pass):
                if secret:
                    output = output.replace(secret, "[REDACTED]")
            return output

        bloody_ad = "`bloodyAD` ([source](https://github.com/CravateRouge/bloodyAD))"
        ldap = (
            "`LDAPConnection` ([source]"
            "(https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py))"
        )
        record_name = escape_evidence_value(dns_results["record_name"])
        record_ip = escape_evidence_value(dns_results["record_ip"])
        operator = escape_evidence_value(session_data["standard_user"])
        confirmation = dns_results["confirmation_status"]
        if confirmation == "confirmed":
            confirmation_text = (
                f"Then, the A record for `{record_name}` with address `{record_ip}` "
                f"was confirmed via a Lightweight Directory Access Protocol (LDAP) query "
                f"using Impacket's {ldap}:"
            )
        elif confirmation == "unconfirmed":
            confirmation_text = (
                f"Then, a Lightweight Directory Access Protocol (LDAP) query using Impacket's "
                f"{ldap} did not confirm the expected A record for `{record_name}` "
                f"with address `{record_ip}`:"
            )
        elif confirmation == "incomplete":
            confirmation_text = (
                f"Then, Lightweight Directory Access Protocol (LDAP) confirmation of "
                f"`{record_name}` using Impacket's {ldap} was not completed."
            )
        else:
            raise ValueError(f"Unexpected DNS confirmation status: {confirmation}")
        finding = findings[0]
        finding.commentary_excerpts = [
            CommentaryExcerpt(
                f"First, the DNS record `{record_name}` was created using the standard user "
                f"account `{operator}` and {bloody_ad}:",
                captured_output("dns-record-create"),
                "bash",
            ),
            CommentaryExcerpt(confirmation_text, captured_output("dns-record-confirm"), "text"),
        ]
        if dns_results["cleanup_method"] == "Standard User":
            cleanup_text = f"Finally, {bloody_ad} was also used to remove the temporary DNS record:"
        else:
            cleanup_text = (
                f"Removal of the temporary DNS record using the standard user account and "
                f"{bloody_ad} was not confirmed:"
            )
        finding.commentary_excerpts.append(CommentaryExcerpt(
            cleanup_text, captured_output("dns-record-remove"), "bash",
        ))
        if admin_cleanup_attempted:
            if dns_results["record_deleted"]:
                admin_text = (
                    f"Finally, the temporary DNS record was removed using a Domain "
                    f"Administrator account and {bloody_ad}:"
                )
            else:
                admin_text = (
                    f"Removal using a Domain Administrator account and {bloody_ad} was not "
                    f"confirmed. Manual verification and cleanup of `{record_name}` are required:"
                )
            finding.commentary_excerpts.append(CommentaryExcerpt(
                admin_text, captured_output("dns-record-remove-da"), "bash",
            ))
        elif not dns_results["record_deleted"]:
            finding.commentary_excerpts.append(CommentaryExcerpt(
                f"Manual verification and cleanup of `{record_name}` are required."
            ))
        for excerpt in finding.commentary_excerpts:
            if not excerpt.output and excerpt.introduction.endswith(":"):
                excerpt.introduction = excerpt.introduction[:-1] + "."
        finding.evidence.clear()
    if findings and evidence:
        print_section("DNS Record Creation - Command Evidence")
        screenshot_steps = []
        has_summary = any(record.name == "dns-record-confirm" for record in evidence)
        display_evidence = [
            record for record in evidence if not (has_summary and record.name == "dns-record-query")
        ]
        titles = {
            "dns-record-create": "1. Creating a DNS record",
            "dns-record-query": "2. Checking the DNS record via LDAP",
            "dns-record-confirm": "2. Checking the DNS record via LDAP",
            "dns-record-remove": "3. Removing the DNS record as standard user",
            "dns-record-remove-da": "4. Removing the DNS record as Domain Administrator",
        }
        previous_title = None
        for index, record in enumerate(display_evidence):
            if index:
                console.print()
            title = titles.get(record.name, record.name)
            if title != previous_title:
                console.print(Text(title, style="bold cyan"))
            output = format_check_evidence(record)
            console.print(output, markup=False, highlight=False)
            if title == previous_title:
                screenshot_steps[-1].output += f"\n{output}"
            else:
                if std_pass:
                    output = output.replace(std_pass, "[REDACTED]")
                screenshot_steps.append(ScreenshotStep(
                    title, output,
                    wrap=record.name != "dns-record-create",
                    highlights=(
                        r"successfully added", r"successfully removed",
                        r"^Result: (?P<hl>confirmed)$",
                        r"^Record: (?P<hl>.+)$",
                    ),
                ))
            previous_title = title
        for finding in findings:
            finding.screenshot_steps.extend(screenshot_steps)

    record_findings(findings)

def run_pre2k_checks(
    std_pass: str | None = None,
) -> None:
    """
    Execute pre-Windows 2000 computer account assessment checks.

    This check identifies pre-created computer accounts susceptible to the 
    legacy pre-Windows 2000 machine account password convention.

    Findings are generated when Kerberos authentication can be achieved using
    predictable default machine account credentials.
    """

    session_data = require_session()

    print_section("Pre-Windows 2000 Computer Accounts")

    if std_pass is None:

        std_pass = (authenticate_standard_user())

    with (
        capture_check_evidence() as evidence,
        progress("Checking pre-created computer accounts..."),
    ):

        pre2k_results, findings = (
            pre2k_check(
                session_data["dc_ip"],
                session_data["standard_user"],
                std_pass,
                session_data["domain"],
            )
        )

    for finding in findings:
        finding.evidence_in_commentary = True
        finding.show_evidence_heading = False

    validations = {}
    validation_evidence = []
    successful_accounts = [
        account for account in pre2k_results["accounts"]
        if pre2k_results["account_tgts"].get(account.casefold().removesuffix("$")) == "Successful"
    ]
    if pre2k_results.get("tgt_obtained") and not successful_accounts:
        record_incomplete(
            "Pre2K LDAP validation", "",
            "A TGT was obtained but no matching account was identified.",
        )
    if successful_accounts:
        domain = session_data.get("domain")
        dc_hostname = next(
            (
                controller.get("hostname")
                for controller in session_data.get("dc_controllers", [])
                if isinstance(controller, dict)
                and controller.get("ip") == session_data["dc_ip"]
                and isinstance(controller.get("hostname"), str)
            ),
            None,
        )
        if dc_hostname and "." not in dc_hostname and domain:
            dc_hostname = f"{dc_hostname}.{domain.rstrip('.')}"
        hostname_error = ""
        if not dc_hostname and domain and pre2k_results.get("tickets"):
            try:
                dc_hostname = resolve_dc_hostname(session_data["dc_ip"], domain)
            except (ADKitError, OSError, ValueError, RuntimeError) as exc:
                hostname_error = f"Could not determine the target DC hostname: {exc}"
        with (
            capture_check_evidence() as validation_evidence,
            progress("Validating Pre-Windows 2000 tickets against LDAP..."),
        ):
            for account in successful_accounts:
                credential = pre2k_results.get("tickets", {}).get(account.casefold())
                if not domain:
                    reason = "The domain name is missing."
                    success = False
                elif credential is None:
                    reason = pre2k_results.get("ticket_errors", {}).get(
                        account.casefold(),
                        "The acquired TGT could not be verified for LDAP validation.",
                    )
                    success = False
                elif not dc_hostname:
                    reason = hostname_error or "The target DC hostname is missing."
                    success = False
                else:
                    success, reason = validate_pre2k_ldap(
                        account, domain, session_data["dc_ip"], credential, dc_hostname,
                    )
                validations[account.casefold()] = success
                if not success:
                    record_incomplete("Pre2K LDAP validation", account, reason)

    table = Table()

    table.add_column("Account", style="cyan")
    table.add_column("TGT Acquisition")
    if successful_accounts:
        table.add_column("LDAP Validation")
    for account in pre2k_results["accounts"]:
        status = pre2k_results["account_tgts"].get(
            account.casefold().removesuffix("$"), "Unknown"
        )
        if status == "Successful":
            status = "[red]✗ Successful[/red]"
        row: list[Text | str] = [object_text([account]), status]
        if successful_accounts:
            validated = validations.get(account.casefold())
            row.append(
                "[red]✗ Successful[/red]" if validated is True
                else "[yellow]Unknown[/yellow]" if validated is False
                else "-"
            )
        table.add_row(*row)
    if not pre2k_results["accounts"]:
        table.add_row("-", "Not observed")
    console.print(table)

    if findings:
        print_section("Pre-Windows 2000 Computer Accounts - Probe Evidence")
        screenshot_steps = []
        for record in evidence:
            if record.name == "pre2k":
                title = "1. Enumerating pre-created accounts and requesting TGTs"
                output = format_check_evidence(record)
                console.print(Text(title, style="bold cyan"))
                console.print(output, markup=False, highlight=False)
                accounts = sorted(
                    pre2k_results["accounts"],
                    key=lambda account: pre2k_results["account_tgts"].get(
                        account.casefold().removesuffix("$")
                    ) != "Successful",
                )
                account_lines = []
                for account in accounts[:5]:
                    status = pre2k_results["account_tgts"].get(
                        account.casefold().removesuffix("$"), "Unknown"
                    )
                    display_account = (
                        account.replace(std_pass, "[REDACTED]") if std_pass else account
                    )
                    account_lines.extend((
                        "", f"Account: {escape_evidence_value(display_account)}",
                        f"TGT request: {status}",
                    ))
                notes = [
                    line for line in record.stdout.splitlines()
                    if any(
                        term in line.casefold()
                        for term in ("error", "failed", "rejected", "could not")
                    )
                ]
                if std_pass:
                    notes = [line.replace(std_pass, "[REDACTED]") for line in notes]
                target = session_data["dc_ip"]
                if std_pass:
                    target = target.replace(std_pass, "[REDACTED]")
                summary = (
                    f"Target DC: {target}\nSource: LDAP search and Kerberos TGT requests\n"
                    + "\n".join(account_lines)
                )
                if len(accounts) > 5:
                    summary += f"\n(+{len(accounts) - 5} more candidate accounts)"
                if notes:
                    summary += "\n\n" + "\n".join(notes[:5])
                    if len(notes) > 5:
                        summary += f"\n(+{len(notes) - 5} more diagnostics)"
                summary_output = format_check_evidence(record, summary)
                if std_pass:
                    summary_output = summary_output.replace(std_pass, "[REDACTED]")
                screenshot_steps.append(ScreenshotStep(
                    title, summary_output,
                    highlights=(r"^Account: (?P<hl>.+)$", r"^TGT request: Successful$"),
                ))
        for index, record in enumerate(validation_evidence):
            console.print()
            if index == 0:
                console.print(Text("2. Validating TGTs against LDAP", style="bold cyan"))
            output = format_check_evidence(record)
            console.print(output, markup=False, highlight=False)
            if index == 0:
                screenshot_steps.append(
                    ScreenshotStep("2. Validating TGTs against LDAP", output, _PRE2K_PROOF)
                )
            else:
                screenshot_steps[-1].output += f"\n\n{output}"
        for finding in findings:
            finding.screenshot_steps.extend(screenshot_steps)
            acquisition = next(
                (step for step in screenshot_steps if step.title.startswith("1.")), None
            )
            if acquisition is not None:
                finding.commentary_excerpts.append(CommentaryExcerpt(
                    "", acquisition.output, "text",
                ))
            if validation_evidence:
                validation_output = "\n\n".join(
                    format_check_evidence(record) for record in validation_evidence[:5]
                )
                if std_pass:
                    validation_output = validation_output.replace(std_pass, "[REDACTED]")
                remaining = len(validation_evidence) - 5
                if remaining > 0:
                    validation_output += f"\n\n(+{remaining} more LDAP validation results)"
                finding.commentary_excerpts.append(
                    CommentaryExcerpt("", validation_output, "text")
                )

    record_findings(findings)
