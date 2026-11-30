import ast
import re

import typer
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from ad_kit.checks.dns import dns_record_creation_check
from ad_kit.checks.local_admin import local_admin_check
from ad_kit.checks.maq import delete_machine_account, maq_check
from ad_kit.checks.password_never_expires import password_never_expires_check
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
from ad_kit.core.finding import EvidenceTable, Finding, ScreenshotStep
from ad_kit.core.findings import (
    format_counted_commentary,
    load_finding,
    load_finding_definition,
)
from ad_kit.core.privileged import get_account_privileged_groups
from ad_kit.core.util import (
    count_form,
    count_text,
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

_PRE2K_PROOF = (r"TGT successfully obtained", r"^Bind response: authenticated")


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
        format_counted_commentary(finding, len(local_admin_results["hosts"]), "system", "systems")
        finding.evidence_table = EvidenceTable(
            "The following table summarises indicated local administrator access:",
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
            finding, controller_count, "Domain Controller (DC)", "Domain Controllers (DCs)"
        )
        finding.evidence_table = EvidenceTable(
            "The following table summarises indicated administrative access to DCs:",
            ("Domain Controller",),
            [(controller,) for controller in local_admin_results["domain_controllers"]],
        )
        finding.evidence_in_commentary = True

        findings.append(finding)

    for finding in findings:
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
                "Source: Authenticated SMB probe",
                new_card=True,
                table=EvidenceTable("", ("Field", "Observed value"), [
                    ("Host", target),
                    ("ADMIN$ connection", result),
                ]),
                highlighted_rows=(1,),
            ))
        if finding.screenshot_steps:
            finding.technical_details = (
                "An authenticated SMB session attempted to connect to the `ADMIN$` share. "
                "No files were created."
            )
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
            else prose_value(value)
        }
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

    commentary = [finding.commentary.strip()]
    if weak_settings:
        commentary.append(
            "The default domain policy contained the following "
            + count_form(len(weak_settings), "setting", "settings")
            + " that may not align with common security practices:\n\n"
            + "\n".join(describe_setting(setting, password_policy) for setting in weak_settings)
        )

    resultant_detail = ""
    resultant_context: FineGrainedPolicy | None = None
    if resultant_checked:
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
            resultant_detail = f"It was the resultant policy for testing account `{user}`."
            resultant_context = resultant_pso
        else:
            dn = resultant_dn.replace("`", "\\`")
            resultant_detail = (
                f"Testing account `{user}` had resultant fine-grained policy `{dn}`, "
                "but its settings could not be matched to the assessed policies."
            )
    if resultant_detail and resultant_context is None:
        commentary.append(resultant_detail)

    for pso in fine_grained:
        pso_assessment = password_policy_assessment(pso.settings)
        pso_weak = [
            setting for setting, status in pso_assessment.items()
            if status.startswith("[red]")
        ]
        name = pso.name.replace("`", "\\`")
        if pso.applies_to:
            assignment = ", ".join(
                f"`{entry.replace('`', chr(92) + '`')}`" for entry in pso.applies_to
            )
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
            values = ", ".join(
                f"{setting.replace('_', ' ')}: "
                + ("at least " if setting == "minimum_age" else "")
                + prose_value(pso.settings[setting])
                for setting in improvements
            )
            details += (
                f" Unlike the default policy, the following settings met the assessment "
                f"baseline: {values}. For accounts for which this is the effective policy, "
                "these settings address the corresponding default-policy weaknesses."
            )
        elif weak_settings:
            details += (
                " The assessed settings did not confirm that this policy addresses any of "
                "the identified default-policy weaknesses."
            )
        if pso is resultant_context:
            details += " " + resultant_detail
        if (pso.applies_to or pso is resultant_pso) and pso_weak:
            details += (
                " The policy contained the following "
                + count_form(len(pso_weak), "setting", "settings")
                + " that may not align with common security practices:\n\n"
                + "\n".join(
                    describe_setting(setting, pso.settings, fine_grained=True)
                    for setting in pso_weak
                )
            )
        commentary.append(details)

    notes = []
    if fine_grained:
        notes.append(
            "Policy assignments do not establish the effective policy for every "
            "account. Direct assignments, group membership, and policy precedence can affect "
            "which policy applies; verify the resultant policy for affected accounts."
        )
        references.append(
            "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/"
            "get-started/adac/fine-grained-password-policies"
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

    default_attributes = {
        "minimum_length": "minPwdLength", "password_history": "pwdHistoryLength",
        "minimum_age": "minPwdAge", "complexity": "pwdProperties",
        "observation_window": "lockoutObservationWindow",
        "lockout_duration": "lockoutDuration", "lockout_threshold": "lockoutThreshold",
    }
    pso_attributes = {
        "minimum_length": "msDS-MinimumPasswordLength",
        "password_history": "msDS-PasswordHistoryLength",
        "minimum_age": "msDS-MinimumPasswordAge",
        "complexity": "msDS-PasswordComplexityEnabled",
        "reversible_encryption": "msDS-PasswordReversibleEncryptionEnabled",
        "observation_window": "msDS-LockoutObservationWindow",
        "lockout_duration": "msDS-LockoutDuration",
        "lockout_threshold": "msDS-LockoutThreshold",
    }
    relevant_settings = set(weak_settings)
    relevant_settings.update(
        setting
        for pso in fine_grained
        if pso.applies_to or pso is resultant_pso
        for setting, status in password_policy_assessment(pso.settings).items()
        if status.startswith("[red]")
    )
    if "minimum_age" in relevant_settings:
        relevant_settings.add("password_history")
    attribute_sets = {
        "password-policy": {
            default_attributes[setting].casefold()
            for setting in relevant_settings if setting in default_attributes
        },
        "password-policy-fine-grained": {
            "name", "msds-passwordsettingsprecedence", "msds-psoappliesto",
            *(pso_attributes[setting].casefold()
              for setting in relevant_settings if setting in pso_attributes),
        },
        "password-policy-resultant": {"msds-resultantpso"},
    }
    subjects = {
        "password-policy": "Default domain policy",
        "password-policy-fine-grained": "Fine-grained password policies",
        "password-policy-resultant": "Testing account's resultant policy",
    }

    def inline_code(value: str) -> str:
        for secret in (std_pass, da_pass):
            if secret:
                value = value.replace(secret, "[REDACTED]")
        fence = "`" * (max((len(match) for match in re.findall(r"`+", value)), default=0) + 1)
        padding = " " if value.startswith("`") or value.endswith("`") else ""
        return f"{fence}{padding}{value}{padding}{fence}"

    def captured_text(value: str) -> str:
        try:
            decoded = ast.literal_eval(value)
        except (SyntaxError, ValueError):
            return value
        return ascii(decoded)[1:-1] if isinstance(decoded, str) else value

    queries: list[tuple[str | None, str, list[str], list[str]]] = []
    for record in policy_evidence:
        if record.name not in subjects:
            continue
        captured_lines = record.stdout.splitlines()
        fields = {}
        lines: list[str] = []
        returned: list[str] = []
        unassigned_object = False
        for index, line in enumerate(captured_lines):
            name, separator, value = line.partition(": ")
            if not separator:
                continue
            if name in {"Target", "Bind response", "Search response"}:
                fields[name] = value
            elif name == "Filter":
                lines.append(f"- Filter: {inline_code(value)}")
            elif name == "Object" and record.name == "password-policy-fine-grained":
                object_lines = []
                next_index = index + 1
                while next_index < len(captured_lines):
                    object_line = captured_lines[next_index]
                    if object_line.startswith("Object: "):
                        break
                    object_lines.append(object_line)
                    next_index += 1
                name_values = [
                    item.removeprefix("  name: ")
                    for item in object_lines if item.startswith("  name: ")
                ]
                matches = []
                if len(name_values) == 1:
                    for pso in fine_grained:
                        redacted_name = (
                            pso.name.replace(da_pass, "[REDACTED]") if da_pass else pso.name
                        )
                        captured_name = ascii(redacted_name)
                        if da_pass:
                            captured_name = captured_name.replace(da_pass, "[REDACTED]")
                        if captured_name == name_values[0]:
                            matches.append(pso)
                unassigned_object = (
                    len(matches) == 1 and matches[0].assignments_seen
                    and not matches[0].applies_to and matches[0] is not resultant_pso
                )
                lines.append(f"- Policy object: {inline_code(captured_text(value))}")
            elif name == "Error":
                lines.append(f"- Query error: {inline_code(value)}")
            elif (
                name.startswith("  ")
                and name.strip().partition(";")[0].casefold() in attribute_sets[record.name]
            ):
                attribute = name.strip()
                if record.name == "password-policy-fine-grained" and (
                    attribute.casefold() == "name" or unassigned_object
                ):
                    continue
                if record.name == "password-policy":
                    returned.append(inline_code(f"{attribute}={captured_text(value)}"))
                else:
                    lines.append(f"- {attribute}: {inline_code(captured_text(value))}")
        if returned:
            lines.append("- Returned: " + "; ".join(returned) + ".")
        if record.name == "password-policy-fine-grained" and any(
            line.startswith("Search response: success;") for line in captured_lines
        ):
            for pso in fine_grained:
                if not pso.applies_to:
                    status = (
                        "no assignments reported" if pso.assignments_seen
                        else "assignments could not be verified"
                    )
                    lines.append(
                        f"- msDS-PSOAppliesTo for {inline_code(pso.name)}: {status}."
                    )
        if record.name == "password-policy-resultant" and resultant_checked and not resultant_dn:
            lines.append("- msDS-ResultantPSO: not returned.")
        if lines or fields:
            intro = f"**{subjects[record.name]}**"
            query_metadata = []
            if not fields.get("Search response", "").startswith("success;"):
                query_metadata.append("query attempted")
            target = fields.get("Target")
            identity = fields.get("Bind response", "")
            if identity.startswith("authenticated as "):
                captured_identity = identity.removeprefix("authenticated as ")
                try:
                    decoded_identity = ast.literal_eval(captured_identity)
                except (SyntaxError, ValueError):
                    query_metadata.append(
                        f"authenticated as {inline_code(captured_identity)} (unparsed)"
                    )
                else:
                    if isinstance(decoded_identity, str):
                        if decoded_identity.startswith("u:"):
                            decoded_identity = (
                                decoded_identity[2:].rsplit("\\", 1)[-1].split("@", 1)[0]
                            )
                        captured_identity = ascii(decoded_identity)[1:-1]
                    query_metadata.append(f"authenticated as {inline_code(captured_identity)}")
            queries.append((target, intro, query_metadata, lines))
    if queries:
        targets = {target for target, _, _, _ in queries}
        shared_target = next(iter(targets)) if len(targets) == 1 else None
        technical_details = []
        if shared_target:
            technical_details.append(
                "The following LDAP queries targeted domain controller "
                f"{inline_code(shared_target)}."
            )
        for target, intro, query_metadata, lines in queries:
            if target and not shared_target:
                query_metadata.insert(0, f"domain controller {inline_code(target)}")
            if query_metadata:
                intro += " (" + "; ".join(query_metadata) + ")"
            technical_details.append(
                intro + ":" + ("\n\n" + "\n".join(lines) if lines else "")
            )
        commentary.append("#### Technical details\n\n" + "\n\n".join(technical_details))

    finding.commentary = "\n\n".join(commentary)
    finding.commentary_note = " ".join(notes)
    remediation_intro = (
        "Review the affected default or fine-grained password policies against "
        "organisational requirements and the controls in place:"
        if fine_grained else finding.remediation.strip()
    )
    validation = (
        "Test proposed changes, verify the resultant policy for affected accounts, "
        "and communicate changes to users and service owners."
        if fine_grained else
        "Test proposed changes and communicate them to affected users and service owners."
    )
    finding.remediation = (
        remediation_intro + "\n\n" + "\n".join(dict.fromkeys(remediation))
        + "\n\n" + validation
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
        ]
        if pso and fgpp_incomplete:
            lines.append("Policy enumeration: Incomplete")
        rows: list[tuple[str, ...]] = []
        highlights = []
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
            rows.append((label, value))
            if statuses[key].startswith("[red]") and (
                pso is None or pso.applies_to or pso is resultant_pso
            ):
                highlights.append(len(rows) - 1)
        if highlights:
            lines.extend(["", "Highlighted settings may not align with common security practices."])
        if pso:
            lines.extend(["", f"Precedence: {screenshot_text(pso.precedence)}"])
            if pso.applies_to:
                label = (
                    "Reported assignments" if pso.assignments_seen
                    else "Reported assignments (incomplete)"
                )
                lines.append(f"{label}:")
                lines.extend(f"  {screenshot_text(entry)}" for entry in pso.applies_to)
                lines.append("Assignments do not establish the effective policy for every account.")
            else:
                lines.append(
                    "Assignments: None reported" if pso.assignments_seen
                    else "Assignments: Unknown"
                )
            if pso is resultant_pso:
                lines.append(
                    "Resultant policy for testing account: "
                    + screenshot_text(session_data["standard_user"])
                )
        return ScreenshotStep(
            title, "\n".join(lines), new_card=True,
            table=EvidenceTable("", ("Setting", "Observed value"), rows),
            highlighted_rows=tuple(highlights),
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
        if not fine_grained:
            result = (
                "No policies available to display; enumeration was incomplete."
                if fgpp_incomplete else "No fine-grained password policies were returned."
            )
            finding.screenshot_steps.append(ScreenshotStep(
                "Fine-grained password policies",
                f"Target: {screenshot_text(session_data['dc_ip'])}\n"
                "Source: Authenticated LDAP query\n\n" + result,
                new_card=True,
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
        display_limit = None
        omission_note = ""
        if finding.id == "PASS-003" and groups is not None:
            rows.sort(key=lambda row: not bool(groups.get(row[0].casefold())))
            privileged_count = sum(bool(groups.get(row[0].casefold())) for row in rows)
            limit = max(10, privileged_count)
            omitted = len(rows) - limit
            if omitted > 0:
                display_limit = limit
                omission_note = (
                    f"+{omitted} more {count_form(omitted, 'account', 'accounts')} not shown."
                )
        finding.evidence_table = EvidenceTable(
            finding.evidence_table.introduction,
            columns,
            rows,
            display_limit=display_limit,
            omission_note=omission_note,
        )
        finding.evidence.clear()
        finding.evidence_in_commentary = True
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

    detail_lines = []
    identity = ""
    for line in record.stdout.splitlines():
        if line.startswith(("Filter: ", "Search response: ", "Error: ")):
            label, _, value = line.partition(": ")
            detail_lines.append(f"- {label}: {code(value)}")
        elif line.startswith("Bind response: authenticated as "):
            captured = line.removeprefix("Bind response: authenticated as ")
            try:
                decoded = ast.literal_eval(captured)
            except (SyntaxError, ValueError):
                identity = captured
            else:
                if isinstance(decoded, str):
                    if decoded.startswith("u:"):
                        decoded = decoded[2:].rsplit("\\", 1)[-1].split("@", 1)[0]
                    identity = ascii(decoded)[1:-1]
                else:
                    identity = captured
    if detail_lines:
        heading = "**LDAP query**"
        if identity:
            heading += f" (authenticated as {code(identity)})"
        finding.technical_details = (
            f"The following LDAP query targeted domain controller {code(dc_ip)}.\n\n"
            + heading + ":\n\n" + "\n".join(detail_lines)
        )
    output = f"Target: {safe(dc_ip)}\nSource: Authenticated LDAP query\nStatus: {status}"
    if omitted:
        output += f"\n+{omitted} more accounts not shown."
    if record.stderr:
        output += "\n\n" + safe(record.stderr)
    finding.screenshot_steps.append(ScreenshotStep(
        title, output, new_card=True,
        table=EvidenceTable(
            "", table.columns, [tuple(safe(value) for value in row) for row in rows]
        ),
        highlighted_rows=tuple(range(len(rows))),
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

def run_password_never_expires_checks(
    std_pass: str | None = None,
) -> None:
    """
    Identify enabled accounts configured with non-expiring passwords.
    """

    session_data = require_session()

    print_section("Password Never Expires Accounts")

    if std_pass is None:
        std_pass = authenticate_standard_user()

    with capture_check_evidence() as evidence, progress(
        "Checking accounts with non-expiring passwords..."
    ):
        results, findings = password_never_expires_check(
            session_data["dc_ip"],
            session_data["standard_user"],
            std_pass,
            session_data["domain"],
        )

    groups = _password_account_groups(
        "Password never expires", session_data["dc_ip"], session_data["standard_user"],
        std_pass, results["accounts"], findings,
    )
    console.print(account_group_table(
        results["accounts"], groups,
        account_heading="Enabled Account", status="Password never expires",
    ))

    for finding in findings:
        _password_account_screenshot(
            finding, "password-never-expires", "Accounts with non-expiring passwords",
            "Password never expires", evidence, session_data["dc_ip"], std_pass,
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
        finding.evidence_in_commentary = True
        finding.evidence_introduction = (
            "The following steps were performed to validate the quota and confirm that "
            "machine accounts could be created and used:"
        )
        finding.show_evidence_heading = False

        finding.evidence.append(
            f"MAQ was configured as `{maq}`."
        )

        if maq_results["machine_created"]:

            finding.evidence.append(
                f"Authenticated user `{session_data['standard_user']}` "
                f"successfully created machine account "
                f"`{maq_results['machine_name']}$`."
            )

        if maq_results["machine_authenticated"]:

            finding.evidence.append(
                f"The created machine account `{maq_results['machine_name']}$` "
                "authenticated successfully."
            )

        if maq_results["machine_deleted"]:

            if maq_results["cleanup_method"] == "Domain Administrator":

                finding.evidence.append(
                    "The machine account was removed using a Domain "
                    "Administrator account."
                )

            else:

                finding.evidence.append(
                    "The machine account was successfully removed using the "
                    "creating account."
                )

        elif maq_results["machine_created"]:

            finding.evidence.append(
                "The machine account could not be removed following "
                "testing and requires manual remediation."
            )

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
                excerpt = f"ms-DS-MachineAccountQuota: {maq_value}"
            elif record.name in titles:
                excerpt = "\n".join(
                    line for line in record.stdout.splitlines()
                    if not line.startswith(("Target: ", "Distinguished name: "))
                )
            output = format_check_evidence(record, excerpt)
            console.print(output, markup=False, highlight=False)
            if title == previous_title:
                screenshot_steps[-1].output += f"\n{output}"
            else:
                if not screenshot_steps:
                    output = f"Target DC: {session_data['dc_ip']}\n{output}"
                if record.name == "maq" and not record.stderr:
                    target = session_data["dc_ip"]
                    if std_pass:
                        target = target.replace(std_pass, "[REDACTED]")
                    screenshot_steps.append(ScreenshotStep(
                        title, f"Target DC: {target}\n"
                        "Source: Authenticated LDAP query",
                        table=EvidenceTable("", ("Setting", "Observed value"), [
                            ("Machine account quota", str(maq_value)),
                        ]),
                        highlighted_rows=(0,) if maq > 0 else (),
                    ))
                elif record.name in {
                    "maq-create-machine", "maq-auth-machine",
                    "maq-delete-machine", "maq-delete-machine-da",
                } and not record.command and not record.stderr:
                    entries = [line.partition(": ") for line in record.stdout.splitlines()]
                    allowed = {
                        "Target", "Method", "Account", "Distinguished name", "Password",
                        "LDAP result", "Result", "Diagnostic", "Error",
                    }
                    if (
                        any(key == "Method" for key, _, _ in entries)
                        and all(separator and key in allowed for key, separator, _ in entries)
                    ):
                        rows: list[tuple[str, ...]] = [
                            (key, value) for key, _, value in entries
                            if key not in {"Target", "Method", "Distinguished name", "Password"}
                        ]
                        methods = [value for key, _, value in entries if key == "Method"]
                        screenshot_steps.append(ScreenshotStep(
                            title, "Source: " + "; ".join(methods),
                            table=EvidenceTable("", ("Field", "Observed value"), rows),
                            highlighted_rows=tuple(
                                index for index, (key, value) in enumerate(rows)
                                if key in {"LDAP result", "Result"}
                                and value.casefold() in {"success", "authenticated"}
                            ),
                        ))
                    else:
                        screenshot_steps.append(ScreenshotStep(
                            title, output, (r"^(?:LDAP )?Result:",), wide=True, width=900,
                        ))
                else:
                    screenshot_steps.append(ScreenshotStep(
                        title, output,
                        (r"^(?:LDAP )?Result:",),
                        wide=True,
                        width=900,
                    ))
            previous_title = title
        for finding in generated_findings:
            finding.screenshot_steps.extend(screenshot_steps)
            finding.technical_details = (
                "The domain's `ms-DS-MachineAccountQuota` attribute was queried over LDAP. "
                "Machine-account creation was tested; cleanup was attempted if an account "
                "was created."
            )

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
                "The temporary DNS record could not be removed following "
                "testing and requires manual remediation."
            )
    elif dns_results["cleanup_method"] == "Domain Admin Required":

        try:
            console.print()
            da_user, da_pass = authenticate_domain_admin()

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
                    "The temporary DNS record could not be removed following "
                    "testing and requires manual remediation."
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
                proof: tuple[str, ...] = (r"successfully added", r"^Result: confirmed")
                if title.startswith("3."):
                    proof = (r"successfully removed",)
                if (
                    record.name in {
                        "dns-record-create", "dns-record-remove", "dns-record-remove-da",
                    }
                    and record.command and record.stdout.strip() and not record.stderr
                ):
                    response = record.stdout.strip()
                    name = dns_results["record_name"]
                    address = dns_results["record_ip"]
                    if std_pass:
                        response = response.replace(std_pass, "[REDACTED]")
                        name = name.replace(std_pass, "[REDACTED]")
                        address = address.replace(std_pass, "[REDACTED]")
                    screenshot_steps.append(ScreenshotStep(
                        title, "Source: DNS record operation",
                        wrap=False,
                        table=EvidenceTable("", ("Field", "Observed value"), [
                            ("DNS record", name), ("A address", address), ("Response", response),
                        ]),
                        highlighted_rows=(2,) if any(
                            phrase in response.casefold()
                            for phrase in ("successfully added", "successfully removed")
                        ) else (),
                    ))
                elif record.name == "dns-record-confirm" and not record.stderr:
                    fields = dict(
                        line.split(": ", 1) for line in record.stdout.splitlines()
                        if ": " in line
                    )
                    expected = {"Target DC", "Method", "Record", "A values", "Result"}
                    if set(fields) == expected and len(record.stdout.splitlines()) == len(expected):
                        confirmed = fields["Result"] == "confirmed"
                        if std_pass:
                            fields = {
                                key: value.replace(std_pass, "[REDACTED]")
                                for key, value in fields.items()
                            }
                        screenshot_steps.append(ScreenshotStep(
                            title,
                            f"Target DC: {fields['Target DC']}\nSource: {fields['Method']}",
                            wrap=False,
                            table=EvidenceTable("", ("Field", "Observed value"), [
                                ("DNS record", fields["Record"]),
                                ("A values", fields["A values"]),
                                ("Result", fields["Result"]),
                            ]),
                            highlighted_rows=(2,) if confirmed else (),
                        ))
                    else:
                        screenshot_steps.append(ScreenshotStep(title, output, proof, wide=True))
                else:
                    screenshot_steps.append(ScreenshotStep(title, output, proof, wide=True))
            previous_title = title
        for finding in findings:
            finding.screenshot_steps.extend(screenshot_steps)
            details = []
            if any(record.name == "dns-record-create" and record.command for record in evidence):
                details.append(
                    "- Record creation and removal were attempted with `bloodyAD` "
                    "([https://github.com/CravateRouge/bloodyAD]"
                    "(https://github.com/CravateRouge/bloodyAD))."
                )
            if has_summary:
                details.append(
                    "- The DNS node was checked using an authenticated LDAP base search "
                    "for `(objectClass=dnsNode)`."
                )
            finding.technical_details = "\n".join(details)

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
        finding.evidence_introduction = (
            "The following proof-of-concept evidence records TGT acquisition and LDAP "
            "authentication validation:"
        )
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
                if success:
                    for finding in findings:
                        finding.evidence.append(
                            f"`{account}` authenticated to LDAP using a Kerberos TGT."
                        )
                else:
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
                title = "1. Finding pre-created accounts and requesting TGTs"
                output = format_check_evidence(record)
                console.print(Text(title, style="bold cyan"))
                console.print(output, markup=False, highlight=False)
                if record.stderr:
                    screenshot_steps.append(ScreenshotStep(title, output, _PRE2K_PROOF))
                    continue
                accounts = sorted(
                    pre2k_results["accounts"],
                    key=lambda account: pre2k_results["account_tgts"].get(
                        account.casefold().removesuffix("$")
                    ) != "Successful",
                )
                rows: list[tuple[str, ...]] = []
                for account in accounts[:5]:
                    status = pre2k_results["account_tgts"].get(
                        account.casefold().removesuffix("$"), "Unknown"
                    )
                    display_account = (
                        account.replace(std_pass, "[REDACTED]") if std_pass else account
                    )
                    rows.append((display_account, status))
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
                summary = f"Target DC: {target}\nSource: LDAP search and Kerberos TGT requests"
                if len(accounts) > len(rows):
                    summary += f"\n+{len(accounts) - len(rows)} more accounts not shown."
                if notes:
                    summary += "\n\n" + "\n".join(notes)
                screenshot_steps.append(ScreenshotStep(
                    title, summary,
                    table=EvidenceTable("", ("Computer account", "TGT request"), rows),
                    highlighted_rows=tuple(
                        index for index, row in enumerate(rows) if row[1] == "Successful"
                    ),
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
            if any(record.name == "pre2k-query" for record in evidence):
                finding.technical_details = (
                    "The LDAP filter "
                    "`(&(objectClass=computer)(userAccountControl=4128))` "
                    "identified candidate computer accounts. Kerberos TGTs were requested "
                    "for those candidates."
                )

    record_findings(findings)
