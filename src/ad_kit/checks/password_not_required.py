"""
Accounts configured without a required password assessment check.
"""

from dataclasses import dataclass
from typing import Literal, TypedDict

from impacket.ldap.ldap import LDAPConnection, LDAPSessionError
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.checks.passwords import (
    effective_account_lockout_state,
    password_policy_check,
    query_password_flag_accounts,
)
from ad_kit.core.checks import CheckEvidence, append_captured_evidence, get_evidence_dir
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import EvidenceTable, Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.util import count_form, count_text, escape_evidence_value


@dataclass(frozen=True)
class BlankPasswordAttempt:
    account: str
    outcome: Literal["skipped", "rejected", "accepted", "inconclusive"]
    detail: str


class PasswordNotRequiredResult(TypedDict):
    accounts: list[str]
    account_count: int


def _safe_detail(detail: str, password: str) -> str:
    return detail.replace(password, "[REDACTED]") if password else detail


def _blank_password_summary(
    attempts: list[BlankPasswordAttempt],
) -> str:
    attempted = [attempt for attempt in attempts if attempt.outcome != "skipped"]
    rejected = [attempt for attempt in attempted if attempt.outcome == "rejected"]
    accepted = [attempt for attempt in attempted if attempt.outcome == "accepted"]
    inconclusive = [attempt for attempt in attempted if attempt.outcome == "inconclusive"]

    if not attempted:
        return (
            "No blank-password authentication attempts were made because the lockout "
            "safety check did not permit any identified account to be tested. "
            "Per-account reasons follow."
        )
    if len(rejected) == len(attempted):
        if len(attempted) == 1:
            account_description = (
                "the identified account"
                if len(attempts) == 1
                else "the only account that met the lockout safety check"
            )
            return (
                "A single authentication attempt using a blank password was made against "
                f"{account_description} but was unsuccessful, suggesting that the account "
                "has a password configured rather than accepting blank-password authentication."
            )
        if len(attempted) == len(attempts):
            return (
                "A single authentication attempt using a blank password was made against "
                "each of the identified accounts but the attempts were unsuccessful, "
                "suggesting that the accounts have passwords configured rather than "
                "accepting blank-password authentication."
            )
        return (
            f"A single authentication attempt using a blank password was made against "
            f"each of {count_text(len(attempted))} eligible "
            f"{count_form(len(attempted), 'account', 'accounts')}; all attempts were "
            "unsuccessful, suggesting that those accounts have passwords configured "
            "rather than accepting blank-password authentication."
        )

    summary = (
        f"A single blank-password authentication attempt was made against each of "
        f"{count_text(len(attempted))} eligible "
        f"{count_form(len(attempted), 'account', 'accounts')}."
    )
    outcomes = []
    if rejected:
        outcomes.append(
            f"{count_text(len(rejected))} "
            f"{count_form(len(rejected), 'attempt was', 'attempts were')} rejected"
        )
    if accepted:
        outcomes.append(
            f"{count_text(len(accepted))} "
            f"{count_form(len(accepted), 'attempt was', 'attempts were')} accepted"
        )
    if inconclusive:
        outcomes.append(
            f"{count_text(len(inconclusive))} "
            f"{count_form(len(inconclusive), 'attempt could', 'attempts could')} not be confirmed"
        )
    return summary + " Results: " + "; ".join(outcomes) + ". Per-account details follow."


def blank_password_authentication_check(
    dc_ip: str,
    username: str,
    password: str,
    domain: str,
    accounts: list[str],
) -> EvidenceTable:
    """Attempt one blank-password bind per account with more than two attempts remaining."""
    attempts: list[BlankPasswordAttempt] = []
    try:
        default_policy = password_policy_check(dc_ip, username, password)
        default_threshold_text = default_policy["lockout_threshold"]
        if not default_threshold_text.isdecimal():
            raise CheckExecutionError(
                "password-not-required-lockout",
                [],
                stderr="The domain lockout threshold could not be determined.",
            )
        default_threshold = int(default_threshold_text)
    except CheckExecutionError as exc:
        detail = _safe_detail(exc.stderr or str(exc), password)
        attempts.extend(
            BlankPasswordAttempt(
                account,
                "skipped",
                f"The effective lockout policy could not be read: {detail}",
            )
            for account in accounts
        )
    else:
        for index, account in enumerate(accounts, start=1):
            try:
                bad_pwd_count, threshold = effective_account_lockout_state(
                    dc_ip,
                    username,
                    password,
                    account,
                    default_threshold,
                    f"password-not-required-lockout-{index}",
                )
            except CheckExecutionError as exc:
                detail = _safe_detail(exc.stderr or str(exc), password)
                attempts.append(BlankPasswordAttempt(
                    account,
                    "skipped",
                    f"The account's current bad-password count or effective lockout "
                    f"threshold could not be determined: {detail}",
                ))
                continue

            remaining = None if threshold == 0 else threshold - bad_pwd_count
            if remaining is not None and remaining <= 2:
                remaining_text = (
                    "the threshold was already reached or exceeded"
                    if remaining <= 0
                    else f"{count_text(remaining)} failed "
                    f"{count_form(remaining, 'attempt remained', 'attempts remained')} "
                    "before the lockout threshold"
                )
                attempts.append(BlankPasswordAttempt(
                    account,
                    "skipped",
                    f"Not attempted: {remaining_text} ({bad_pwd_count}/{threshold} bad "
                    "passwords already recorded); the two-attempt safety margin was "
                    "preserved.",
                ))
                continue

            if threshold == 0:
                preflight = (
                    f"Preflight: {bad_pwd_count} bad passwords recorded; "
                    "the effective policy disables lockout."
                )
            else:
                preflight = (
                    f"Preflight: {bad_pwd_count}/{threshold} bad passwords recorded; "
                    f"{remaining} attempts remained before lockout."
                )
            connection = None
            try:
                connection = LDAPConnection(
                    f"ldap://{domain.rstrip('.')}",
                    dstIp=dc_ip,
                )
                connection._socket.settimeout(10)
                connection.login(user=account, password="", domain=domain.rstrip("."))
            except LDAPSessionError as exc:
                error = _safe_detail(str(exc), password)
                if "invalidcredentials" in error.casefold():
                    attempts.append(BlankPasswordAttempt(
                        account,
                        "rejected",
                        f"{preflight} The DC rejected the blank-password authentication.",
                    ))
                else:
                    attempts.append(BlankPasswordAttempt(
                        account,
                        "inconclusive",
                        f"{preflight} The LDAP bind failed: {type(exc).__name__}: {error}",
                    ))
            except (OSError, SSL.Error, EOFError, PyAsn1Error) as exc:
                error = _safe_detail(str(exc), password)
                attempts.append(BlankPasswordAttempt(
                    account,
                    "inconclusive",
                    f"{preflight} The LDAP bind result could not be confirmed: "
                    f"{type(exc).__name__}: {error}",
                ))
            else:
                attempts.append(BlankPasswordAttempt(
                    account,
                    "accepted",
                    f"{preflight} The DC accepted the blank-password authentication.",
                ))
            finally:
                if connection is not None:
                    connection.close()

    lines = [
        f"Target DC: {dc_ip}",
        "Method: one NTLM/SASL LDAP bind with a blank password per eligible account",
        "Safety check: account badPwdCount and effective lockout threshold read from the target DC",
    ]
    lines.extend(
        f"Account: {ascii(attempt.account)}\n"
        f"Result: {attempt.outcome}\n"
        f"Details: {ascii(attempt.detail)}"
        for attempt in attempts
    )
    output = "\n".join(lines)
    (get_evidence_dir() / "password-not-required-blank-auth.txt").write_text(
        output + "\n", encoding="utf-8"
    )
    append_captured_evidence([
        CheckEvidence("password-not-required-blank-auth", [], output, "")
    ])

    def cell(value: str) -> str:
        return escape_evidence_value(value).replace("|", "\\|")

    return EvidenceTable(
        _blank_password_summary(attempts),
        ("Account", "Blank-password authentication"),
        [(cell(attempt.account), cell(attempt.detail)) for attempt in attempts],
    )


def password_not_required_check(
    dc_ip: str,
    username: str,
    password: str,
    domain: str,
) -> tuple[PasswordNotRequiredResult, list[Finding]]:
    """
    Identify enabled user accounts with the PASSWD_NOTREQD flag set.

    Args:
        dc_ip:
            Domain Controller IP address.

        username:
            Domain username.

        password:
            Domain password.

        domain:
            Active Directory DNS domain.

    Returns:
        A tuple containing the enabled user account names and generated findings.
    """

    enabled_accounts = query_password_flag_accounts(
        "password-not-required", dc_ip, domain, username, password, 32
    )
    results: PasswordNotRequiredResult = {
        "accounts": enabled_accounts,
        "account_count": len(enabled_accounts),
    }

    findings: list[Finding] = []
    if enabled_accounts:
        finding = load_finding("password_policy", "PASS-002")
        format_counted_commentary(
            finding, len(enabled_accounts), "account", "accounts", operator=username,
        )
        finding.evidence_table = EvidenceTable(
            "The following enabled "
            f"{count_form(len(enabled_accounts), 'account', 'accounts')} "
            "had the `PASSWD_NOTREQD` flag set:",
            ("Enabled Account",),
            [(account,) for account in enabled_accounts],
        )
        finding.evidence_in_commentary = True
        finding.commentary_note_after_evidence = True
        findings.append(finding)

    return results, findings
