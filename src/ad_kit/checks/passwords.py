"""
Password-related assessment checks.
"""

from dataclasses import dataclass, field

from impacket.ldap.ldap import LDAPConnection, LDAPSessionError
from impacket.ldap.ldapasn1 import (
    SearchResultEntry,
    SimplePagedResultsControl,
)
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.checks.ldap import (
    authenticated_ldap_search,
    domain_base_dn,
    domain_scope_control,
    ldap_attributes,
    verify_ldap_identity,
)
from ad_kit.checks.ldap import (
    escape_ldap_filter as _escape_ldap_filter,
)
from ad_kit.core.checks import (
    PASSWORD_POLICY_BASELINE,
    CheckEvidence,
    append_captured_evidence,
    duration_to_minutes,
    get_evidence_dir,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.util import require_session

UNKNOWN = "[yellow]⚠ Unknown[/yellow]"
MANUAL_UNLOCK = "Until manually unlocked"
MANUAL_UNLOCK_LDAP = "-9223372036854775808"


def query_password_flag_accounts(
    name: str, dc_ip: str, domain: str, username: str, password: str, flag: int
) -> list[str]:
    """Query enabled accounts with a password-related userAccountControl flag."""
    domain = domain.rstrip(".")
    try:
        base_dn = domain_base_dn(domain)
    except ValueError as exc:
        raise CheckExecutionError(name, [], stderr=str(exc)) from None
    ldap_filter = f"(userAccountControl:1.2.840.113556.1.4.803:={flag})"
    evidence = [
        f"Target: {dc_ip}",
        f"Search base: {base_dn}",
        "Bind: authenticated NTLM/SASL; password not recorded",
        f"Filter: {ldap_filter}",
        "Attributes: sAMAccountName, userAccountControl",
        "Search scope: domain naming context",
    ]
    connection = None
    try:
        connection = LDAPConnection(f"ldap://{domain}", baseDN=base_dn, dstIp=dc_ip)
        connection.login(user=username, password=password, domain=domain)

        identity = verify_ldap_identity(connection, username)
        evidence.append(f"Bind response: authenticated as {ascii(identity)}")

        rows = connection.search(
            searchFilter=ldap_filter,
            attributes=["sAMAccountName", "userAccountControl"],
            sizeLimit=0,
            searchControls=[
                SimplePagedResultsControl(criticality=True, size=1000), domain_scope_control()
            ],
        )
        accounts: set[str] = set()
        for row in rows:
            if not isinstance(row, SearchResultEntry):
                raise ValueError(
                    "LDAP returned a referral or unexpected search response "
                    f"({type(row).__name__})."
                )
            attributes: dict[str, list[str]] = {}
            for attribute in row["attributes"]:
                attribute_name = str(attribute["type"]).casefold()
                if attribute_name not in {"samaccountname", "useraccountcontrol"}:
                    continue
                if attribute_name in attributes:
                    raise ValueError("LDAP returned a duplicate account attribute.")
                attributes[attribute_name] = [
                    value.asOctets().decode("utf-8") for value in attribute["vals"]
                ]
            names = attributes.get("samaccountname", [])
            flags = attributes.get("useraccountcontrol", [])
            if len(names) != 1 or not names[0] or len(flags) != 1:
                raise ValueError("LDAP returned an account without a unique name and flags.")
            account_flags = int(flags[0])
            if not 0 <= account_flags <= 0xFFFFFFFF or not account_flags & flag:
                raise ValueError("LDAP returned an account without the requested flag.")
            if not account_flags & 2 and not names[0].endswith("$"):
                accounts.add(names[0])
        result = sorted(accounts)
        evidence.extend([
            f"Search response: success; {len(result)} enabled user accounts returned",
            "Accounts:",
            *(f"  {ascii(account)}" for account in result),
        ])
    except (LDAPSessionError, OSError, SSL.Error, EOFError, PyAsn1Error, ValueError) as exc:
        error = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        evidence.append(f"Error: {type(exc).__name__}: {error}")
        output = "\n".join(evidence)
        if password:
            output = output.replace(password, "[REDACTED]")
        (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
        append_captured_evidence([CheckEvidence(name, [], output, "")])
        raise CheckExecutionError(name, [], stderr=error) from None
    finally:
        if connection is not None:
            connection.close()

    output = "\n".join(evidence)
    if password:
        output = output.replace(password, "[REDACTED]")
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(name, [], output, "")])
    return result


@dataclass
class FineGrainedPolicy:
    name: str
    settings: dict[str, str] = field(default_factory=dict)
    applies_to: list[str] = field(default_factory=list)
    precedence: str = ""
    assignments_seen: bool = False


def _policy_entries(
    evidence: str, dc_ip: str, username: str, password: str, query: str, attributes: list[str]
) -> list[tuple[str, dict[str, list[str]]]]:
    rows, _ = authenticated_ldap_search(
        evidence, dc_ip, require_session()["domain"], username, password, query, attributes
    )
    entries: list[tuple[str, dict[str, list[str]]]] = []
    try:
        for row in rows:
            dn = str(row["objectName"])
            if not dn:
                raise ValueError("LDAP returned an entry without a distinguished name.")
            attrs = {
                key: [value.decode("utf-8").strip() for value in values]
                for key, values in ldap_attributes(row).items()
            }
            if any(not value for values in attrs.values() for value in values):
                raise ValueError("LDAP returned an empty attribute value.")
            entries.append((dn, attrs))
    except (ValueError, PyAsn1Error) as exc:
        raise CheckExecutionError(evidence, [], stderr=str(exc)) from None
    return entries


def _one(attrs: dict[str, list[str]], name: str) -> str:
    values = attrs.get(name.casefold(), [])
    return values[0] if len(values) == 1 else UNKNOWN


def _duration(value: str, *, lockout: bool = False) -> str:
    if lockout and value == MANUAL_UNLOCK_LDAP:
        return MANUAL_UNLOCK
    try:
        ticks = int(value)
    except ValueError:
        return UNKNOWN
    if ticks > 0 or ticks <= -9223372036854775808 or (-ticks) % 600000000:
        return UNKNOWN
    minutes = -ticks // 600000000
    if lockout and minutes == 0:
        return UNKNOWN
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    parts = [
        f"{count} {unit}{'s' if count != 1 else ''}"
        for count, unit in ((days, "day"), (hours, "hour"), (minutes, "minute")) if count
    ]
    return " ".join(parts) or "0 minutes"


def resultant_password_policy(
    dc_ip: str, admin: str, password: str, standard_user: str,
) -> str | None:
    """Return the resultant PSO DN, or None when a verified user has no reported PSO."""
    evidence = "password-policy-resultant"
    account = standard_user.rsplit("\\", 1)[-1]
    attribute = "userPrincipalName" if "@" in account else "sAMAccountName"
    query = f"(&(objectClass=user)({attribute}={_escape_ldap_filter(account)}))"
    entries = _policy_entries(
        evidence, dc_ip, admin, password, query,
        ["sAMAccountName", "userPrincipalName", "msDS-ResultantPSO"],
    )
    if len(entries) != 1 or [
        value.casefold() for value in entries[0][1].get(attribute.casefold(), [])
    ] != [account.casefold()]:
        raise CheckExecutionError(
            evidence, [], stderr=f"Could not identify the testing account; see {evidence}.txt."
        )
    values = entries[0][1].get("msds-resultantpso", [])
    if len(values) > 1:
        raise CheckExecutionError(
            evidence, [], stderr=f"Multiple resultant policies were returned; see {evidence}.txt."
        )
    return values[0] if values else None


def resultant_policy_name(
    dc_ip: str, admin: str, password: str, policy_dn: str,
) -> str:
    """Identify a resultant PSO by its full DN and require its name to be unique."""
    evidence = "password-policy-resultant-pso"
    entries = _policy_entries(
        evidence, dc_ip, admin, password, "(objectClass=msDS-PasswordSettings)", ["name"],
    )
    matches = [attrs["name"][0] for dn, attrs in entries
               if dn.casefold() == policy_dn.casefold() and len(attrs.get("name", [])) == 1]
    if len(matches) != 1 or sum(
        1 for _, attrs in entries
        for name in attrs.get("name", []) if name.casefold() == matches[0].casefold()
    ) != 1:
        raise CheckExecutionError(
            evidence, [],
            stderr=f"Could not uniquely identify the resultant policy; see {evidence}.txt.",
        )
    return matches[0]


def fine_grained_password_policies(
    dc_ip: str, username: str, password: str
) -> tuple[list[FineGrainedPolicy], str | None]:
    """Read fine-grained password settings and assignments using LDAP."""
    entries = _policy_entries(
        "password-policy-fine-grained", dc_ip, username, password,
        "(objectClass=msDS-PasswordSettings)", [
            "name", "msDS-PasswordSettingsPrecedence", "msDS-PSOAppliesTo",
            "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength",
            "msDS-MinimumPasswordAge", "msDS-PasswordComplexityEnabled",
            "msDS-PasswordReversibleEncryptionEnabled", "msDS-LockoutObservationWindow",
            "msDS-LockoutThreshold", "msDS-LockoutDuration",
        ],
    )
    policies: list[FineGrainedPolicy] = []
    incomplete = False
    names: set[str] = set()
    for _, attrs in entries:
        name = _one(attrs, "name")
        precedence = _one(attrs, "msDS-PasswordSettingsPrecedence")
        if name == UNKNOWN or name.casefold() in names or not precedence.isdecimal():
            incomplete = True
            continue
        names.add(name.casefold())
        ranged = [key for key in attrs if key.startswith("msds-psoappliesto;range=")]
        assignments_seen = not ranged
        assignments = attrs.get("msds-psoappliesto", [])
        if ranged:
            if (
                len(ranged) == 1 and ranged[0] == "msds-psoappliesto;range=0-*"
                and "msds-psoappliesto" not in attrs
            ):
                assignments = attrs[ranged[0]]
                assignments_seen = True
            else:
                incomplete = True
                if len(ranged) == 1 and ranged[0].startswith("msds-psoappliesto;range=0-"):
                    assignments = attrs[ranged[0]]
        settings = {
            "minimum_length": _one(attrs, "msDS-MinimumPasswordLength"),
            "password_history": _one(attrs, "msDS-PasswordHistoryLength"),
            "minimum_age": _duration(_one(attrs, "msDS-MinimumPasswordAge")),
            "complexity": {"true": "Enabled", "false": "Disabled"}.get(
                _one(attrs, "msDS-PasswordComplexityEnabled").lower(), UNKNOWN
            ),
            "reversible_encryption": {"true": "Enabled", "false": "Disabled"}.get(
                _one(attrs, "msDS-PasswordReversibleEncryptionEnabled").lower(), UNKNOWN
            ),
            "observation_window": _duration(_one(attrs, "msDS-LockoutObservationWindow")),
            "lockout_threshold": _one(attrs, "msDS-LockoutThreshold"),
            "lockout_duration": _duration(_one(attrs, "msDS-LockoutDuration"), lockout=True),
        }
        policies.append(FineGrainedPolicy(
            name=name, precedence=precedence, settings=settings,
            applies_to=assignments, assignments_seen=assignments_seen,
        ))
    if incomplete:
        return policies, (
            "Fine-grained policy enumeration was incomplete or could not be verified; "
            "see password-policy-fine-grained.txt evidence"
        )
    return policies, None


def password_policy_check(
    dc_ip: str,
    username: str,
    password: str,
) -> dict[str, str]:
    """
    Retrieve and parse the domain password policy.

    Args:
        dc_ip: Domain Controller IP address.
        username: LDAP username.
        password: LDAP password.

    Returns:
        Dictionary containing password policy
        settings.
    """

    domain = require_session()["domain"]
    try:
        base = domain_base_dn(domain)
    except ValueError as exc:
        raise CheckExecutionError("password-policy", [], stderr=str(exc)) from None
    entries = _policy_entries(
        "password-policy", dc_ip, username, password,
        f"(&(objectClass=domainDNS)(distinguishedName={_escape_ldap_filter(base)}))",
        ["minPwdLength", "pwdHistoryLength", "minPwdAge", "maxPwdAge", "pwdProperties",
         "lockoutObservationWindow", "lockoutDuration", "lockoutThreshold"],
    )
    if len(entries) != 1 or entries[0][0].casefold() != base.casefold():
        raise CheckExecutionError(
            "password-policy", [], stderr="LDAP did not return the unique domain policy object."
        )
    attrs = entries[0][1]
    properties = _one(attrs, "pwdProperties")
    complexity = (
        "Enabled" if int(properties) & 1 else "Disabled"
    ) if properties.isdecimal() and int(properties) <= 0xFFFFFFFF else UNKNOWN
    return {
        "minimum_length": _one(attrs, "minPwdLength"),
        "password_history": _one(attrs, "pwdHistoryLength"),
        "minimum_age": _duration(_one(attrs, "minPwdAge")),
        "complexity": complexity,
        "observation_window": _duration(_one(attrs, "lockoutObservationWindow")),
        "lockout_duration": _duration(_one(attrs, "lockoutDuration"), lockout=True),
        "lockout_threshold": _one(attrs, "lockoutThreshold"),
    }


def effective_account_lockout_state(
    dc_ip: str,
    username: str,
    password: str,
    account: str,
    default_threshold: int,
    evidence_name: str,
) -> tuple[int, int]:
    """Return an account's current DC-local bad-password count and effective threshold."""
    account_filter = (
        f"(&(objectClass=user)(sAMAccountName={_escape_ldap_filter(account)}))"
    )
    entries = _policy_entries(
        evidence_name,
        dc_ip,
        username,
        password,
        account_filter,
        ["sAMAccountName", "badPwdCount", "msDS-ResultantPSO"],
    )
    if len(entries) != 1:
        raise CheckExecutionError(
            evidence_name, [], stderr=f"Could not uniquely read lockout state for {account}."
        )
    _, attrs = entries[0]
    names = attrs.get("samaccountname", [])
    bad_pwd_count = _one(attrs, "badPwdCount")
    bad_pwd_count_number = int(bad_pwd_count) if bad_pwd_count.isdecimal() else -1
    if (
        len(names) != 1
        or names[0].casefold() != account.casefold()
        or not 0 <= bad_pwd_count_number <= 0xFFFFFFFF
    ):
        raise CheckExecutionError(
            evidence_name, [], stderr=f"Could not verify badPwdCount for {account}."
        )

    resultant_pso = attrs.get("msds-resultantpso", [])
    if len(resultant_pso) > 1:
        raise CheckExecutionError(
            evidence_name, [], stderr=f"Could not identify one effective policy for {account}."
        )
    threshold = default_threshold
    if resultant_pso:
        pso_dn = resultant_pso[0]
        pso_entries = _policy_entries(
            f"{evidence_name}-pso",
            dc_ip,
            username,
            password,
            "(&(objectClass=msDS-PasswordSettings)"
            f"(distinguishedName={_escape_ldap_filter(pso_dn)}))",
            ["msDS-LockoutThreshold"],
        )
        if (
            len(pso_entries) != 1
            or pso_entries[0][0].casefold() != pso_dn.casefold()
        ):
            raise CheckExecutionError(
                evidence_name, [], stderr=f"Could not verify the effective policy for {account}."
            )
        threshold_text = _one(pso_entries[0][1], "msDS-LockoutThreshold")
        if not threshold_text.isdecimal():
            raise CheckExecutionError(
                evidence_name, [], stderr=f"Could not read the lockout threshold for {account}."
            )
        threshold = int(threshold_text)

    if not 0 <= threshold <= 0xFFFFFFFF:
        raise CheckExecutionError(
            evidence_name, [], stderr=f"The lockout threshold for {account} was invalid."
        )
    return bad_pwd_count_number, threshold


def password_policy_assessment(
    policy: dict[str, str],
) -> dict[str, str]:
    """
    Assess the password policy against
    the AD-Kit baseline.
    """

    assessment = {}

    #---------------------------------------------------------------------------
    # MINIMUM LENGTH
    #---------------------------------------------------------------------------

    if not policy["minimum_length"].isdecimal():
        assessment["minimum_length"] = UNKNOWN
    elif int(policy["minimum_length"]) < PASSWORD_POLICY_BASELINE["minimum_length"]:
        assessment["minimum_length"] = "[red]✗ Too Short[/red]"
    else:
        assessment["minimum_length"] = "[green]✓ OK[/green]"

    #---------------------------------------------------------------------------
    # PASSWORD HISTORY
    #---------------------------------------------------------------------------

    if not policy["password_history"].isdecimal():
        assessment["password_history"] = UNKNOWN
    elif int(policy["password_history"]) < PASSWORD_POLICY_BASELINE["password_history"]:
        assessment["password_history"] = "[red]✗ Too Low[/red]"
    else:
        assessment["password_history"] = "[green]✓ OK[/green]"

    #---------------------------------------------------------------------------
    # MINIMUM AGE
    #---------------------------------------------------------------------------
    
    minimum_age = policy["minimum_age"].lower()

    minimum_age_minutes = duration_to_minutes(minimum_age)
    if minimum_age in {"none", "not set"} or minimum_age_minutes == 0:
        assessment["minimum_age"] = "[red]✗ Not Set[/red]"
    elif minimum_age_minutes is None:
        assessment["minimum_age"] = UNKNOWN
    elif minimum_age_minutes < PASSWORD_POLICY_BASELINE["minimum_age_days"] * 1440:
        assessment["minimum_age"] = "[red]✗ Too Short[/red]"
    else:
        assessment["minimum_age"] = "[green]✓ OK[/green]"

    #---------------------------------------------------------------------------
    # COMPLEXITY
    #---------------------------------------------------------------------------    

    if policy["complexity"] == "Disabled":
        assessment["complexity"] = "[red]✗ Disabled[/red]"
    elif policy["complexity"] == "Enabled":
        assessment["complexity"] = "[green]✓ OK[/green]"
    else:
        assessment["complexity"] = UNKNOWN

    if "reversible_encryption" in policy:
        if policy["reversible_encryption"] == "Enabled":
            assessment["reversible_encryption"] = "[red]✗ Enabled[/red]"
        elif policy["reversible_encryption"] == "Disabled":
            assessment["reversible_encryption"] = "[green]✓ Disabled[/green]"
        else:
            assessment["reversible_encryption"] = UNKNOWN

    #---------------------------------------------------------------------------
    # OBSERVATION WINDOW
    #---------------------------------------------------------------------------

    observation_window = duration_to_minutes(
        policy["observation_window"]
    )

    threshold = policy["lockout_threshold"]
    if threshold.isdecimal() and int(threshold) == 0:
        assessment["observation_window"] = "[yellow]Not applicable[/yellow]"
    elif not threshold.isdecimal() or observation_window is None:
        assessment["observation_window"] = UNKNOWN
    elif observation_window < PASSWORD_POLICY_BASELINE["observation_window_minutes"]:
        assessment["observation_window"] = (
            "[red]✗ Too Short[/red]"
        )
    else:
        assessment["observation_window"] = (
            "[green]✓ OK[/green]"
        )

    #---------------------------------------------------------------------------
    # LOCKOUT DURATION
    #---------------------------------------------------------------------------

    lockout_duration = duration_to_minutes(
        policy["lockout_duration"]
    )

    if threshold.isdecimal() and int(threshold) == 0:
        assessment["lockout_duration"] = "[yellow]Not applicable[/yellow]"
    elif threshold.isdecimal() and policy["lockout_duration"] == MANUAL_UNLOCK:
        assessment["lockout_duration"] = "[green]✓ Manual unlock[/green]"
    elif not threshold.isdecimal() or lockout_duration is None:
        assessment["lockout_duration"] = UNKNOWN
    elif lockout_duration == 0:
        assessment["lockout_duration"] = "[green]✓ Manual unlock[/green]"
    elif lockout_duration < PASSWORD_POLICY_BASELINE["lockout_duration_minutes"]:
        assessment["lockout_duration"] = (
            "[red]✗ Too Short[/red]"
        )
    else:
        assessment["lockout_duration"] = (
            "[green]✓ OK[/green]"
        )

    #---------------------------------------------------------------------------
    # LOCKOUT THRESHOLD
    #---------------------------------------------------------------------------

    if not policy["lockout_threshold"].isdecimal():
        assessment["lockout_threshold"] = UNKNOWN
    elif int(policy["lockout_threshold"]) == 0 or int(policy["lockout_threshold"]) > 10:
        assessment["lockout_threshold"] = (
            "[red]✗ Too Permissive[/red]"
        )
    else:
        assessment["lockout_threshold"] = (
            "[green]✓ OK[/green]"
        )

    return assessment