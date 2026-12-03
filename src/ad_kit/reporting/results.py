"""Collect findings from checks and write the requested reports."""

from dataclasses import replace
from pathlib import Path

from ad_kit.core.console import console, print_success, print_warning
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import load_finding_definition
from ad_kit.core.util import count_form, count_text
from ad_kit.reporting import html, json, screenshots, sureformat

_findings: list[Finding] = []
_incomplete: list[str] = []
_observations: list[str] = []
_failed_checks = False


def reset() -> None:
    """Start a new reporting run."""
    global _failed_checks
    _findings.clear()
    _incomplete.clear()
    _observations.clear()
    _failed_checks = False
    json.reset()


def finding_count() -> int:
    return len(_findings)


def finding_ids_since(start: int) -> list[str]:
    return [f.id for f in _findings[start:]]


def incomplete_count() -> int:
    return len(_incomplete)


def last_incomplete() -> str:
    return _incomplete[-1] if _incomplete else ""


def incomplete_since(start: int) -> list[str]:
    return _incomplete[start:]


def observation_count() -> int:
    return len(_observations)


def observations_since(start: int) -> list[str]:
    return _observations[start:]


def record_observation(observation: str) -> None:
    """Record a concise confirmed result for the batch progress display."""
    _observations.append(observation)


def record_check_failure() -> None:
    """Mark a check that could not be executed."""
    global _failed_checks
    _failed_checks = True


def has_failed_checks() -> bool:
    return _failed_checks


_SUPERSEDED_BY = {"ASREP-002": "ASREP-001", "KERB-002": "KERB-001"}


def record_findings(findings: list[Finding]) -> None:
    """Collect all findings for the HTML and JSON exports."""
    _findings.extend(findings)
    json.collect(findings)


def _fold_base_findings(findings: list[Finding]) -> list[Finding]:
    """Merge each base finding (-001) into its privileged variant (-002).

    The privileged variant already implies the base finding, so the HTML
    report shows one finding listing every account, with privileged group
    membership where it applies.
    """
    by_id = {finding.id: finding for finding in findings}
    folded: dict[str, Finding] = {}
    for variant_id, base_id in _SUPERSEDED_BY.items():
        variant, base = by_id.get(variant_id), by_id.get(base_id)
        if variant is None or base is None:
            continue
        merged = replace(variant)
        if base.commentary_excerpts:
            merged.commentary_excerpts = list(base.commentary_excerpts)
            merged.commentary_evidence_intro = base.commentary_evidence_intro
        if base.evidence_table and variant.evidence_table:
            groups = {
                row[0].casefold(): row[1] for row in variant.evidence_table.rows
            }
            total = len(base.evidence_table.rows)
            privileged = sum(
                row[0].casefold() in groups for row in base.evidence_table.rows
            )
            account_count = f"{count_text(total)} {count_form(total, 'account', 'accounts')}"
            if variant_id == "ASREP-002":
                introduction = (
                    f"The following {account_count}, including {count_text(privileged)} "
                    f"privileged, {count_form(total, 'was', 'were')} configured without "
                    "Kerberos pre-authentication:"
                )
            else:
                introduction = (
                    f"The following {account_count} associated with SPNs, including "
                    f"{count_text(privileged)} privileged, can be found below:"
                )
            merged.evidence_table = EvidenceTable(
                introduction,
                ("Account", "Privileged Group"),
                [
                    (row[0], groups.get(row[0].casefold(), "-"))
                    for row in base.evidence_table.rows
                ],
                list_pairs=True,
            )
        merged.affected_assets = sorted(
            set(variant.affected_assets) | set(base.affected_assets)
        )
        folded[variant_id] = merged
    return [
        folded.get(finding.id, finding)
        for finding in findings
        if finding.id not in {_SUPERSEDED_BY[v] for v in folded}
    ]


def _fold_builtin_accounts(findings: list[Finding]) -> list[Finding]:
    """Combine the built-in account findings for the HTML report and images."""
    guest = next((finding for finding in findings if finding.id == "PRIV-003"), None)
    administrator = next((finding for finding in findings if finding.id == "PRIV-004"), None)
    if guest is None or administrator is None:
        return findings
    if guest.evidence_table is None or administrator.evidence_table is None:
        raise ValueError("Built-in account findings are missing their evidence tables.")
    if not administrator.evidence_table.rows:
        raise ValueError("Built-in Administrator finding is missing its account name.")
    definition = load_finding_definition("privileged_excessive", "PRIV-004")
    admin_name = administrator.evidence_table.rows[0][1]
    guidance = definition["name_guidance"][
        "administrator" if admin_name.casefold() == "administrator" else "other"
    ]
    paragraphs = list(dict.fromkeys(
        paragraph.strip()
        for finding in (administrator, guest)
        for paragraph in finding.commentary.strip().split("\n\n")
        if paragraph.strip()
    ))
    admin_method = administrator.commentary.strip().split("\n\n")[-1].strip()
    guest_method = guest.commentary.strip().split("\n\n")[-1].strip()
    if admin_method == guest_method and admin_method in paragraphs:
        paragraphs.remove(admin_method)
        paragraphs.append(admin_method)
    if len(paragraphs) >= 4:
        paragraphs[1] = f"{paragraphs[1]} {paragraphs[2]}"
        del paragraphs[2]

    combined = replace(
        guest,
        id="PRIV-003-004",
        title="Built-in Administrator and Guest Accounts Enabled",
        commentary="\n\n".join(paragraphs),
        commentary_note=definition["combined_note"],
        remediation=definition["combined_remediation"].format(
            admin_guidance=guidance["remediation"]
        ).strip(),
        references=list(dict.fromkeys([*administrator.references, *guest.references])),
        evidence_table=None,
        show_evidence=False,
        show_excerpts_when_evidence_hidden=True,
        commentary_evidence_intro="",
        commentary_excerpts_introduction=(
            "Summaries of the captured LDAP account status for both accounts is listed below:"
        ),
        commentary_excerpts=[
            replace(excerpt, introduction="")
            for finding in (administrator, guest)
            for excerpt in finding.commentary_excerpts
        ],
        technical_details="\n\n".join(dict.fromkeys(filter(
            None, (administrator.technical_details, guest.technical_details)
        ))),
        screenshot_steps=[
            replace(step, new_card=False)
            for finding in (administrator, guest)
            for step in finding.screenshot_steps
        ],
    )
    return [
        combined if finding is guest else finding
        for finding in findings if finding is not administrator
    ]


def record_incomplete(
    check: str, host: str, reason: str, *, notify: bool = True
) -> None:
    """Record and display a check that could not be completed."""
    entry = f"{check} - {host}: {reason}" if host else f"{check}: {reason}"
    _incomplete.append(entry)
    if notify:
        print_warning(f"Incomplete: {entry}")


def write_reports(
    directory: Path, *, run_name: str = "all", domain: str | None = None,
    session: dict[str, object] | None = None, export_images: bool = False,
) -> None:
    """Write the full HTML report and the selected integration export."""
    basename = f"ad-kit_findings_{run_name}"
    folded = _fold_builtin_accounts(_fold_base_findings(_findings))
    html.write_report(folded, directory / f"{basename}.html", _incomplete)
    written = 0
    if export_images:
        written = screenshots.export_screenshot_images(folded, directory)
        if written:
            console.print()
            print_success(
                f"Wrote {written} screenshot-evidence {count_form(written, 'image', 'images')} "
                f"to {directory / 'images'}"
            )
    if _incomplete:
        if not written:
            console.print()
        print_warning(
            f"Assessment incomplete: {len(_incomplete)} coverage "
            f"{count_form(len(_incomplete), 'gap', 'gaps')}. "
            "See the HTML report for details."
        )
    if domain is None:
        json.write_findings(directory / f"{basename}.json")
        return

    host_findings = []
    domain_findings = []
    for finding in _findings:
        if finding.id in sureformat.HOST_FINDING_IDS and finding.affected_assets:
            host_findings.append(finding)
        else:
            if finding.id in sureformat.HOST_FINDING_IDS:
                print_warning(
                    f"Finding {finding.id} has no affected hosts; exporting under domain."
                )
            domain_findings.append(json.integration_finding(finding))
    domain_findings.sort(key=lambda item: (item["id"].casefold(), item["description"].casefold()))
    controllers = []
    if host_findings:
        try:
            controllers = sureformat.dc_inventory(session or {})
        except sureformat.DCExportError as exc:
            print_warning(f"Cannot use DC inventory: {exc}")
    dns_server = (session or {}).get("dc_ip")
    if dns_server is not None and not isinstance(dns_server, str):
        print_warning("Cannot use the session DNS server: its IP is not a string.")
        dns_server = None
    sureformat.write_findings(
        directory / f"{basename}.xml", domain.lower(), domain_findings,
        controllers=controllers, host_findings=host_findings,
        dns_server=dns_server,
    )
