"""Assessment workflow orchestration and check dispatch."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from ad_kit.checks.ldap import ldap_connection_scope
from ad_kit.core.console import console as console
from ad_kit.core.exceptions import ADKitError
from ad_kit.core.util import (
    count_form,
    ensure_assessment_session,
    get_artefacts_dir,
    require_session,
)
from ad_kit.reporting import results

from .checks.credentials import (
    authenticate_domain_admin,
    authenticate_standard_user,
    end_batch,
    start_batch,
)
from .checks.hosts import run_autologon_checks, run_nopac_checks, run_scriptpath_checks
from .checks.policy import (
    run_dns_checks,
    run_local_admin_checks,
    run_maq_checks,
    run_password_not_required_checks,
    run_password_policy_checks,
    run_pre2k_checks,
)
from .checks.privileged import (
    run_adcs_checks,
    run_coercion_checks,
    run_delegation_checks,
    run_kerberoast_checks,
    run_ldap_info_checks,
    run_privileged_group_checks,
)
from .checks.unauthenticated import (
    run_asreproast_checks,
    run_ldap_checks,
    run_smb_checks,
    run_tombstone_checks,
)

CheckRunner = Callable[[str | None], str | None]

ui = Console()

@dataclass(frozen=True, slots=True)
class CheckDefinition:
    runner: CheckRunner
    requires_authentication: bool


def _without_password(check: Callable[[], None]) -> CheckRunner:
    def run(std_pass: str | None) -> str | None:
        check()
        return std_pass

    return run


def _with_password(check: Callable[[str | None], None]) -> CheckRunner:
    def run(std_pass: str | None) -> str | None:
        check(std_pass)
        return std_pass

    return run


def _record_skipped_check(module: str, exc: Exception) -> None:
    ui.print(f"[yellow]![/yellow] {module:<24}[yellow]skipped: {exc}[/yellow]")
    results.record_incomplete(module, "", str(exc), notify=False)
    results.record_check_failure()
    _advance()


_tracker: Progress | None = None
_task: TaskID | None = None


@contextmanager
def _pause_tracking() -> Iterator[None]:
    tracker = _tracker
    if tracker is None or not tracker.live.is_started:
        yield
        return
    tracker.stop()
    try:
        yield
    finally:
        tracker.start()


@contextmanager
def _tracking(total: int) -> Iterator[None]:
    """Show a live progress bar with a current/total check counter."""
    global _tracker, _task
    bar = Progress(
        SpinnerColumn(),
        TextColumn("[cyan]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=ui,
        transient=True,
    )
    with bar:
        _tracker, _task = bar, bar.add_task("Starting...", total=total)
        try:
            yield
        finally:
            _tracker = _task = None


def _advance() -> None:
    if _tracker is not None and _task is not None:
        _tracker.update(_task, advance=1, refresh=True)


def _announce(module: str) -> None:
    if _tracker is not None and _task is not None:
        _tracker.update(_task, description=f"Running {module}")


def _autologon_stage(stage: str) -> None:
    if _tracker is not None and _task is not None:
        _tracker.update(_task, description=f"Running autologon: {stage}", refresh=True)


def _run_autologon(password: str | None) -> None:
    run_autologon_checks(
        password, output=ui, stage=_autologon_stage, prompt_context=_pause_tracking,
    )
    ui.print()


def _print_summary(findings: int, incomplete: int, total: int) -> None:
    ui.print()
    parts = [f"{total} checks", f"{findings} findings"]
    if incomplete:
        parts.append(f"{incomplete} coverage {count_form(incomplete, 'gap', 'gaps')}")
    ui.print(" · ".join(parts))


@contextmanager
def _quiet_console() -> Iterator[None]:
    previous = console.quiet
    console.quiet = True
    try:
        yield
    finally:
        console.quiet = previous


def _report_step(module: str, findings: int, incomplete: int, observations: int) -> None:
    raised = results.finding_count() - findings
    gaps = results.incomplete_count() - incomplete
    details = results.observations_since(observations)
    if raised:
        noun = count_form(raised, "finding", "findings")
        ids = ", ".join(results.finding_ids_since(findings))
        details.append(f"{raised} {noun} ({ids})")
    if gaps:
        gap_text = f"{gaps} coverage {count_form(gaps, 'gap', 'gaps')}"
        if gaps == 1:
            gap_text += f": {results.last_incomplete()}"
        else:
            categories = list(dict.fromkeys(
                entry.split(" - ", 1)[0].split(": ", 1)[0]
                for entry in results.incomplete_since(incomplete)
            ))
            category_summary = ", ".join(categories[:3])
            if len(categories) > 3:
                category_summary += ", other areas"
            gap_text += f" ({category_summary}); see HTML report"
        details.append(gap_text)
        line = f"[yellow]![/yellow] {module:<24}[yellow]{escape('; '.join(details))}[/yellow]"
    elif raised > 0:
        noun = "finding" if raised == 1 else "findings"
        ids = ", ".join(results.finding_ids_since(findings))
        count = f"{raised} {noun}"
        observation = "; ".join(results.observations_since(observations))
        prefix = f"{escape(observation)}; " if observation else ""
        line = f"[red]●[/red] {module:<24}[red]{prefix}{count:<12}[/red][dim]{ids}[/dim]"
    elif module == "autologon":
        text = "; ".join(details) or "No finding reported"
        line = f"[yellow]![/yellow] {module:<24}[yellow]{escape(text)}[/yellow]"
    else:
        observation = "; ".join(details)
        text = f"{observation}; clean" if observation else "clean"
        line = f"[green]✔[/green] {module:<24}[green]{escape(text)}[/green]"
    ui.print(line)
    _advance()


_DA_CHECKS = {
    "autologon": "Winlogon registry fallback after Standard User routes fail",
    "pass-pol": "fine-grained password policy assessment",
    "maq": "clean-up of the test machine account",
    "dns": "clean-up of the test DNS record",
}


_STD_OPTIONAL = {
    "smb": ("signing, SMBv1", "share access"),
    "asreproast": ("roasting", "privileged group lookup"),
}


def _credentials_panel(modules: list[str], std_checks: list[str], da_checks: list[str]) -> Panel:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="cyan", no_wrap=True)
    table.add_column(style="bold", no_wrap=True)
    table.add_column(style="dim")
    open_rows = [("ldap", "")] if "ldap" in modules else []
    open_rows += [(m, _STD_OPTIONAL[m][0]) for m in modules if m in _STD_OPTIONAL]
    for i, (m, note) in enumerate(open_rows):
        table.add_row("No credentials" if i == 0 else "", m, note)
    required = [m for m in std_checks if m not in _STD_OPTIONAL]
    std_rows = []
    if required:
        std_rows.append((f"{len(required)} checks", ", ".join(required)))
    std_rows += [(m, _STD_OPTIONAL[m][1]) for m in std_checks if m in _STD_OPTIONAL]
    for i, (name, note) in enumerate(std_rows):
        table.add_row("Standard User" if i == 0 else "", name, note)
    for i, m in enumerate(da_checks):
        table.add_row("Domain Admin" if i == 0 else "", m, _DA_CHECKS[m])
    return Panel(table, title="Credentials", title_align="left", border_style="cyan", expand=False)


@contextmanager
def _credential_batch(modules: list[str]) -> Iterator[None]:
    """Ask once for the credentials the selected checks may need."""
    unauthenticated_optional = {"ldap", "smb", "asreproast"}
    if unauthenticated_optional.intersection(modules):
        try:
            ensure_assessment_session()
        except (ADKitError, OSError, ValueError, RuntimeError) as exc:
            ui.print(f"[yellow]![/yellow] {exc}")
    std_checks = [m for m in modules if m not in unauthenticated_optional]
    da_checks = [m for m in modules if m in _DA_CHECKS]
    std_pass: str | None = None
    da: tuple[str, str] | None = None
    ui.print()
    try:
        if std_checks or da_checks:
            ui.print(_credentials_panel(modules, std_checks, da_checks))
            ui.print()
        if std_checks and typer.confirm(
            "Provide the Standard User password?", default=True
        ):
            ui.print()
            std_pass = authenticate_standard_user(trailing_blank=False)
        if da_checks:
            ui.print()
        if da_checks and typer.confirm(
            "Provide the Domain Administrator credentials (may be needed for the checks above)?",
            default=True,
        ):
            ui.print()
            da = authenticate_domain_admin()
        elif da_checks:
            ui.print()
    except (ADKitError, OSError, ValueError, RuntimeError) as exc:
        ui.print(f"[yellow]![/yellow] {exc}")
    start_batch(std_pass, da)
    try:
        yield
    finally:
        end_batch()


def _run_step(
    module: str,
    runnable: Callable[[], str | None],
    std_pass: str | None,
) -> str | None:
    """
    Execute a single check step, skipping it gracefully if it fails.

    Args:
        module:
            Assessment module name, used for the skip notice.

        runnable:
            Zero-argument callable that executes the check.

        std_pass:
            Standard User password to reuse across checks.

    Returns:
        The password returned by the check, or the previously supplied
        password when the check returned none or was skipped.
    """

    findings, incomplete = results.finding_count(), results.incomplete_count()
    observations = results.observation_count()
    _announce(module)
    try:
        with _quiet_console():
            result = runnable()
    except (ADKitError, OSError, ValueError, RuntimeError) as exc:
        if (
            results.finding_count() > findings
            or results.incomplete_count() > incomplete
            or results.observation_count() > observations
        ):
            results.record_incomplete(module, "", str(exc), notify=False)
            results.record_check_failure()
            _report_step(module, findings, incomplete, observations)
        else:
            _record_skipped_check(module, exc)
        return std_pass

    _report_step(module, findings, incomplete, observations)
    return result if result is not None else std_pass


def _run_authed(
    module: str,
    check: CheckRunner,
    std_pass: str | None,
) -> str | None:
    """
    Execute an authenticated check step, skipping it if it fails.

    The supplied password is passed through to the check and propagated
    unchanged on success or skip.
    """

    return _run_step(module, lambda: check(std_pass), std_pass)


AVAILABLE_CHECKS: dict[str, CheckDefinition] = {
    "autologon": CheckDefinition(
        _with_password(_run_autologon), False
    ),
    "ldap": CheckDefinition(_without_password(lambda: run_ldap_checks()), False),
    "tombstone": CheckDefinition(
        _with_password(lambda password: run_tombstone_checks(password)), True
    ),
    "smb": CheckDefinition(lambda password: run_smb_checks(password), False),
    "asreproast": CheckDefinition(
        lambda password: run_asreproast_checks(password), False
    ),
    "pass-pol": CheckDefinition(
        _with_password(lambda password: run_password_policy_checks(password)), True
    ),
    "password-not-required": CheckDefinition(
        _with_password(lambda password: run_password_not_required_checks(password)), True
    ),
    "maq": CheckDefinition(_with_password(lambda password: run_maq_checks(password)), True),
    "dns": CheckDefinition(_with_password(lambda password: run_dns_checks(password)), True),
    "pre2k": CheckDefinition(
        _with_password(lambda password: run_pre2k_checks(password)), True
    ),
    "nopac": CheckDefinition(
        _with_password(lambda password: run_nopac_checks(password)), True
    ),
    "scriptPath": CheckDefinition(
        _with_password(lambda password: run_scriptpath_checks(password)), True
    ),
    "privileged": CheckDefinition(
        _with_password(lambda password: run_privileged_group_checks(password)), True
    ),
    "delegation": CheckDefinition(
        _with_password(lambda password: run_delegation_checks(password)), True
    ),
    "kerberoast": CheckDefinition(
        _with_password(lambda password: run_kerberoast_checks(password)), True
    ),
    "adcs": CheckDefinition(_with_password(lambda password: run_adcs_checks(password)), True),
    "local-admin": CheckDefinition(
        _with_password(lambda password: run_local_admin_checks(password)), True
    ),
    "ldap-info": CheckDefinition(
        _with_password(lambda password: run_ldap_info_checks(password)), True
    ),
    "coercion": CheckDefinition(
        _with_password(lambda password: run_coercion_checks(password)), True
    ),
}


def _export_domain(csacyber: bool) -> str | None:
    if not csacyber:
        return None
    session = require_session()
    domain = session.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError(
            "SureFormat export requires a domain in session metadata. Run 'ad-kit enum'."
        )
    return domain.strip()




@ldap_connection_scope()
def run_selected_checks(
    modules: list[str], *, csacyber: bool = False
) -> bool:
    """Execute selected checks, asking once for the credentials they need."""
    unknown = set(modules).difference(AVAILABLE_CHECKS)
    if unknown:
        raise ValueError("Unknown check(s): " + ", ".join(sorted(unknown)))
    with _credential_batch(modules):
        with _tracking(len(modules)):
            outcome = _run_selected_checks(
                modules, csacyber=csacyber
            )
        _print_summary(
            results.finding_count(), results.incomplete_count(), len(modules)
        )
        return outcome


def _run_selected_checks(
    modules: list[str], *, csacyber: bool
) -> bool:
    domain = _export_domain(csacyber)
    results.reset()

    std_pass = None
    auth_error: Exception | None = None

    for module in modules:
        check = AVAILABLE_CHECKS[module]
        if check.requires_authentication and std_pass is None:
            if auth_error is None:
                try:
                    std_pass = authenticate_standard_user(trailing_blank=False)
                except (ADKitError, OSError, ValueError, RuntimeError) as exc:
                    auth_error = exc
            if auth_error is not None:
                _record_skipped_check(module, auth_error)
                continue
        std_pass = _run_step(
            module,
            lambda: check.runner(std_pass),
            std_pass,
        )

    run_name = "_".join(dict.fromkeys(
        module for module in modules if module in AVAILABLE_CHECKS
    )) or "selected"
    results.write_reports(
        get_artefacts_dir(), run_name=run_name, domain=domain,
        session=require_session() if csacyber else None,
    )
    return not results.has_failed_checks()


@ldap_connection_scope()
def run_checks(
    *, csacyber: bool = False, exclude: set[str] | None = None
) -> bool:
    """Execute all assessment checks, asking once for the credentials needed."""
    excluded = exclude or set()
    unknown = excluded.difference(AVAILABLE_CHECKS)
    if unknown:
        raise ValueError("Unknown check(s): " + ", ".join(sorted(unknown)))
    if not set(AVAILABLE_CHECKS).difference(excluded):
        raise ValueError("At least one check must remain.")
    selected = [m for m in AVAILABLE_CHECKS if m not in excluded]
    with _credential_batch(selected):
        with _tracking(len(selected)):
            outcome = _run_all_checks(
                csacyber=csacyber, excluded=excluded
            )
        _print_summary(
            results.finding_count(), results.incomplete_count(), len(selected)
        )
        return outcome


def _run_all_checks(*, csacyber: bool, excluded: set[str]) -> bool:
    domain = _export_domain(csacyber)
    results.reset()

    std_pass = None
    if "ldap" not in excluded:
        _run_step("ldap", lambda: run_ldap_checks(), None)
    if "smb" not in excluded:
        std_pass = _run_step("smb", lambda: run_smb_checks(), None)
    if "asreproast" not in excluded:
        std_pass = _run_authed("asreproast", run_asreproast_checks, std_pass)
    if "autologon" not in excluded:
        _run_step("autologon", lambda: _run_autologon(std_pass), std_pass)

    authenticated_checks = (
        ("local-admin", run_local_admin_checks),
        ("pass-pol", run_password_policy_checks),
        ("password-not-required", run_password_not_required_checks),
        ("maq", run_maq_checks),
        ("dns", run_dns_checks),
        ("pre2k", run_pre2k_checks),
        ("nopac", run_nopac_checks),
        ("scriptPath", run_scriptpath_checks),
        ("privileged", run_privileged_group_checks),
        ("delegation", run_delegation_checks),
        ("kerberoast", run_kerberoast_checks),
        ("adcs", run_adcs_checks),
        ("ldap-info", run_ldap_info_checks),
        ("tombstone", run_tombstone_checks),
        ("coercion", run_coercion_checks),
    )
    auth_error: Exception | None = None
    for module, runner in authenticated_checks:
        if module not in excluded:
            if std_pass is None:
                if auth_error is None:
                    try:
                        std_pass = authenticate_standard_user(trailing_blank=False)
                    except (ADKitError, OSError, ValueError, RuntimeError) as exc:
                        auth_error = exc
                if auth_error is not None:
                    _record_skipped_check(module, auth_error)
                    continue
            std_pass = _run_authed(module, runner, std_pass)

    results.write_reports(
        get_artefacts_dir(), domain=domain,
        session=require_session() if csacyber else None,
    )
    return not results.has_failed_checks()
