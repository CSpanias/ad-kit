"""LDAP-related assessment checks."""

import re
import secrets
from typing import Literal, TypedDict

from impacket.ldap.ldap import LDAPConnection, LDAPSearchError, LDAPSessionError
from impacket.ldap.ldapasn1 import (
    Control,
    ExtendedRequest,
    ExtendedResponse,
    SearchResultEntry,
    SimplePagedResultsControl,
)
from OpenSSL import SSL
from pyasn1.error import PyAsn1Error

from ad_kit.core.checks import (
    CheckEvidence,
    append_captured_evidence,
    get_evidence_dir,
    load_dc_hostnames,
)
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.finding import Finding
from ad_kit.core.findings import format_counted_commentary, load_finding
from ad_kit.core.util import count_form, count_text, parallel_items, require_session, unique_hosts
from ad_kit.reporting.results import record_incomplete

_UNKNOWN = "[yellow]⚠ Unknown[/yellow]"
_ERRORS = (LDAPSessionError, OSError, SSL.Error, EOFError)
_USER_FILTER = "(sAMAccountType=805306368)"


def domain_base_dn(domain: str) -> str:
    domain = domain.rstrip(".")
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", domain):
        raise ValueError("Invalid domain in session metadata.")
    return ",".join(f"DC={label}" for label in domain.split("."))


def escape_ldap_filter(value: str) -> str:
    replacements = {"\\": r"\5c", "*": r"\2a", "(": r"\28", ")": r"\29", "\x00": r"\00"}
    return "".join(replacements.get(char, char) for char in value)


def domain_scope_control() -> Control:
    control = Control()
    control["controlType"] = "1.2.840.113556.1.4.1339"
    control["criticality"] = True
    control["controlValue"] = b""
    return control


def verify_ldap_identity(connection: LDAPConnection, username: str) -> str:
    request = ExtendedRequest()
    request["requestName"] = "1.3.6.1.4.1.4203.1.11.3"
    responses = connection.sendReceive(request)
    if len(responses) != 1:
        raise ValueError("LDAP identity verification returned an unexpected response.")
    response = responses[0]["protocolOp"].getComponent()
    if not isinstance(response, ExtendedResponse) or int(response["resultCode"]) != 0:
        raise ValueError("LDAP identity verification failed.")
    if not response["responseValue"].hasValue():
        raise ValueError("LDAP did not confirm the authenticated identity.")
    identity: str = response["responseValue"].asOctets().decode("utf-8")
    requested = username.rsplit("\\", 1)[-1].split("@", 1)[0].casefold()
    actual = identity[2:].rsplit("\\", 1)[-1].split("@", 1)[0].casefold()
    if not identity.startswith("u:") or not requested or actual != requested:
        raise ValueError("LDAP did not confirm the requested authenticated identity.")
    return identity


def ldap_attributes(entry: SearchResultEntry) -> dict[str, list[bytes]]:
    attributes: dict[str, list[bytes]] = {}
    for attribute in entry["attributes"]:
        name = str(attribute["type"]).casefold()
        if name in attributes:
            raise ValueError(f"LDAP returned duplicate attribute {name}.")
        attributes[name] = [value.asOctets() for value in attribute["vals"]]
    return attributes


class LDAPQueryError(CheckExecutionError):
    def __init__(
        self, name: str, message: str, code: int | None, stage: str, hostname: str
    ) -> None:
        self.ldap_code = code
        self.stage = stage
        self.hostname = hostname
        super().__init__(name, [], stderr=message)


def authenticated_ldap_search(
    name: str,
    dc_ip: str,
    domain: str,
    username: str,
    password: str,
    search_filter: str,
    attributes: list[str],
    *,
    deleted_objects: bool = False,
) -> tuple[list[SearchResultEntry], str]:
    """Run a paged, domain-scoped LDAP search with verified authentication."""
    details = [
        f"Target: {dc_ip}",
        "Bind: authenticated NTLM/SASL; password not recorded",
        f"Filter: {search_filter}",
        f"Attributes: {', '.join(attributes)}",
        "Search scope: domain naming context",
    ]
    connection = None
    stage = "bind"
    hostname = dc_ip
    try:
        base_dn = domain_base_dn(domain)
        search_base = f"CN=Deleted Objects,{base_dn}" if deleted_objects else base_dn
        details.append(f"Search base: {search_base}")
        connection = LDAPConnection(f"ldap://{domain.rstrip('.')}", baseDN=base_dn, dstIp=dc_ip)
        connection.login(user=username, password=password, domain=domain.rstrip("."))
        identity = verify_ldap_identity(connection, username)
        details.append(f"Bind response: authenticated as {ascii(identity)}")
        if deleted_objects:
            stage = "RootDSE"
            root = connection.search(
                searchBase="", scope=0, searchFilter="(objectClass=*)",
                attributes=["dnsHostName"], sizeLimit=0,
            )
            if len(root) != 1 or not isinstance(root[0], SearchResultEntry):
                raise ValueError("LDAP did not return the DC's RootDSE.")
            hostnames = ldap_attributes(root[0]).get("dnshostname", [])
            if len(hostnames) != 1 or not hostnames[0]:
                raise ValueError("LDAP did not return the DC's hostname.")
            hostname = hostnames[0].decode("utf-8").split(".", 1)[0].upper()
            details.append(f"Domain controller: {hostname}")
        controls = [SimplePagedResultsControl(criticality=True, size=1000), domain_scope_control()]
        if deleted_objects:
            controls.append(Control().setComponents("1.2.840.113556.1.4.417", True))
            details.append("Control: show deleted objects")
        stage = "search"
        rows = connection.search(
            searchBase=search_base,
            searchFilter=search_filter,
            attributes=attributes,
            sizeLimit=0,
            searchControls=controls,
        )
        entries = []
        for row in rows:
            if not isinstance(row, SearchResultEntry):
                raise ValueError(
                    f"LDAP returned an unexpected search response ({type(row).__name__})."
                )
            entries.append(row)
        details.append(f"Search response: success; {len(entries)} entries returned")
        for row in entries:
            object_name = str(row["objectName"])
            if password:
                object_name = object_name.replace(password, "[REDACTED]")
            details.append(f"Object: {ascii(object_name)}")
            for attribute in row["attributes"]:
                for value in attribute["vals"]:
                    data = value.asOctets()
                    if password:
                        data = data.replace(password.encode("utf-8"), b"[REDACTED]")
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        text = repr(data)
                    details.append(f"  {attribute['type']}: {ascii(text)}")
    except (LDAPSessionError, OSError, SSL.Error, EOFError, PyAsn1Error, ValueError) as exc:
        message = str(exc).replace(password, "[REDACTED]") if password else str(exc)
        details.append(f"Error: {type(exc).__name__}: {message}")
        output = "\n".join(details)
        if password:
            output = output.replace(password, "[REDACTED]")
        (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
        append_captured_evidence([CheckEvidence(name, [], output, "")])
        code = exc.getErrorCode() if isinstance(exc, LDAPSearchError) else None
        raise LDAPQueryError(name, message, code, stage, hostname) from None
    finally:
        if connection is not None:
            connection.close()

    output = "\n".join(details)
    if password:
        output = output.replace(password, "[REDACTED]")
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(name, [], output, "")])
    return entries, hostname


class LDAPResult(TypedDict):
    dc_hostname: str
    signing: str
    channel_binding: str
    anonymous_bind: str
    anonymous_users: int | None


def _connect(
    host: str, base_dn: str, *, tls: bool = False, signing: bool = False
) -> LDAPConnection:
    scheme = "ldaps" if tls else "ldap"
    return LDAPConnection(f"{scheme}://{host}", baseDN=base_dn, signing=signing)


def _diagnostic(error: str, code: str) -> bool:
    return bool(re.search(rf"\bdata\s+{code}\b", error, re.IGNORECASE))


def _cbt_bind(
    host: str, domain: str, base_dn: str, username: str, password: str, *, invalid: bool
) -> tuple[str, str]:
    connection = None
    try:
        connection = _connect(host, base_dn, tls=True)
        if not hasattr(connection, "channel_binding_value"):
            return "unknown", "Impacket does not expose a channel binding value"
        if invalid:
            token = connection.channel_binding_value
            if not isinstance(token, bytes) or len(token) != 16:
                return "unknown", "Impacket did not provide a valid channel binding value"
            connection.channel_binding_value = bytes([token[0] ^ 1]) + token[1:]
        else:
            connection.channel_binding_value = None
        connection.login(user=username, password=password, domain=domain)
        return "success", "bind succeeded"
    except _ERRORS as exc:
        message = f"{type(exc).__name__}: {exc}"
        if isinstance(exc, LDAPSessionError):
            if _diagnostic(str(exc), "80090346"):
                return "cbt-rejected", message
            if _diagnostic(str(exc), "52e"):
                return "invalid-credentials", message
        return "unknown", message
    finally:
        if connection is not None:
            connection.close()


def _channel_binding(host: str, domain: str, base_dn: str) -> tuple[str, list[str]]:
    username = "adk" + secrets.token_hex(8)
    password = secrets.token_hex(16)
    first, response = _cbt_bind(host, domain, base_dn, username, password, invalid=False)
    evidence = [
        f"Channel binding: LDAPS NTLM bind with test identity {username} and no CBT",
        f"Response: {response}",
    ]
    if first == "cbt-rejected":
        return "Always", evidence
    if first not in {"success", "invalid-credentials"}:
        return _UNKNOWN, evidence

    second, response = _cbt_bind(host, domain, base_dn, username, password, invalid=True)
    evidence.extend(["Channel binding: repeat with an invalid CBT", f"Response: {response}"])
    if second == "cbt-rejected":
        return "When Supported", evidence
    if second == first:
        return "[red]✗ Not Enforced[/red]", evidence
    evidence.append(f"Channel binding responses were inconclusive: {response}")
    return _UNKNOWN, evidence


def _anonymous_user_summary(results: list[LDAPResult]) -> str:
    confirmed = sum(
        1 for result in results
        if (users := result["anonymous_users"]) is not None and users > 0
    )
    empty = sum(result["anonymous_users"] == 0 for result in results)
    unknown = sum(result["anonymous_users"] is None for result in results)

    def controllers(count: int) -> str:
        return f"{count_text(count)} {count_form(count, 'domain controller', 'domain controllers')}"

    if confirmed and confirmed == len(results):
        scope = count_form(
            confirmed, "the affected domain controller", "all affected domain controllers"
        )
        return f"Anonymous user account enumeration was confirmed on {scope}."

    sentences = []
    if confirmed:
        sentences.append(
            f"Anonymous user account enumeration was confirmed on {controllers(confirmed)}."
        )
    if empty:
        sentences.append(f"No user accounts were returned on {controllers(empty)}.")
    if unknown:
        sentences.append(
            f"Anonymous user enumeration could not be confirmed on {controllers(unknown)}."
        )
    return " ".join(sentences)


def _check_controller(
    dc_hostname: str, domain: str,
) -> tuple[LDAPResult, list[tuple[str, str]], list[CheckEvidence]]:
    base_dn = ",".join(f"DC={label}" for label in domain.split("."))
    result: LDAPResult = {
        "dc_hostname": dc_hostname,
        "signing": _UNKNOWN,
        "channel_binding": _UNKNOWN,
        "anonymous_bind": _UNKNOWN,
        "anonymous_users": None,
    }
    incomplete: list[tuple[str, str]] = []
    evidence: list[CheckEvidence] = []
    details = [
        f"Target: {dc_hostname}",
        "LDAP signing: unsigned NTLM/SASL bind with empty username and password",
    ]
    connection = None
    try:
        connection = _connect(dc_hostname, base_dn)
        connection.login(domain=domain)
        result["signing"] = "[red]✗ Not Required[/red]"
        details.append("Response: bind succeeded")
    except _ERRORS as exc:
        details.append(f"Response: {type(exc).__name__}: {exc}")
        if isinstance(exc, LDAPSessionError) and "strongerauthrequired" in str(exc).casefold():
            result["signing"] = "Enforced"
        else:
            incomplete.append(("LDAP signing", str(exc)))
    finally:
        if connection is not None:
            connection.close()

    result["channel_binding"], cbt_details = _channel_binding(dc_hostname, domain, base_dn)
    details.extend(cbt_details)
    if result["channel_binding"] == _UNKNOWN:
        incomplete.append(("LDAP channel binding", cbt_details[-1]))
    binding = result["channel_binding"]
    if binding == "[red]✗ Not Enforced[/red]":
        binding = "Never"
    elif binding == _UNKNOWN:
        binding = "Unknown"
    details.append(f"Channel binding result: {binding}")
    name = f"ldap-{dc_hostname}"
    output = "\n".join(details)
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    evidence.append(CheckEvidence(name, [], output, ""))

    name = f"ldap-anonymous-users-{dc_hostname}"
    details = [
        f"Target: {dc_hostname}",
        "Bind: NTLM/SASL with empty username and password",
        f"Search base: {base_dn}",
        f"Filter: {_USER_FILTER}",
    ]
    connection = None
    bound = False
    try:
        connection = _connect(dc_hostname, base_dn, signing=True)
        connection.login(domain=domain)
        bound = True
        details.append("Bind response: success")
        rows = connection.search(
            searchFilter=_USER_FILTER,
            attributes=["sAMAccountName", "description", "badPwdCount", "pwdLastSet"],
            sizeLimit=0,
            searchControls=[SimplePagedResultsControl(criticality=True, size=1000)],
        )
        entries = [row for row in rows if isinstance(row, SearchResultEntry)]
        result["anonymous_users"] = len(entries)
        result["anonymous_bind"] = (
            "[red]✗ Permitted[/red]" if entries else "[green]✓ Disabled[/green]"
        )
        details.append(f"Search response: success; {len(entries)} user entries returned")
        details.append("Users:")
        for row in entries:
            names = [
                value.asOctets().decode("utf-8", errors="backslashreplace")
                for attribute in row["attributes"]
                if str(attribute["type"]).casefold() == "samaccountname"
                for value in attribute["vals"]
            ]
            details.append(f"  {ascii(names[0]) if names else '<sAMAccountName not returned>'}")
    except _ERRORS as exc:
        details.append(f"Response: {type(exc).__name__}: {exc}")
        message = str(exc).casefold()
        if bound and isinstance(exc, LDAPSessionError) and (
            "operationserror" in message and "successful bind must be completed" in message
        ):
            result["anonymous_bind"] = "[green]✓ Disabled[/green]"
        else:
            incomplete.append(("LDAP anonymous user enumeration", str(exc)))
    finally:
        if connection is not None:
            connection.close()
    output = "\n".join(details)
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    evidence.append(CheckEvidence(name, [], output, ""))
    return result, incomplete, evidence


def ldap_check() -> tuple[list[LDAPResult], list[Finding]]:
    """Check each discovered Domain Controller and aggregate findings."""
    domain = require_session().get("domain")
    if not isinstance(domain, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", domain.rstrip(".")
    ):
        raise ValueError("A valid domain is required in session metadata. Run 'ad-kit enum'.")
    domain = domain.rstrip(".")
    results = []
    for result, incomplete, evidence in parallel_items(
        unique_hosts(load_dc_hostnames()), "LDAP domain controllers",
        lambda host: _check_controller(host, domain),
    ):
        append_captured_evidence(evidence)
        for check, reason in incomplete:
            record_incomplete(check, result["dc_hostname"], reason)
        results.append(result)

    findings: list[Finding] = []
    checks: tuple[
        tuple[Literal["signing", "channel_binding", "anonymous_bind"], str, str], ...
    ] = (
        ("signing", "[red]✗ Not Required[/red]", "LDAP-001"),
        ("channel_binding", "[red]✗ Not Enforced[/red]", "LDAP-002"),
        ("anonymous_bind", "[red]✗ Permitted[/red]", "LDAP-003"),
    )
    for key, status, finding_id in checks:
        affected = sorted({result["dc_hostname"] for result in results if result[key] == status})
        if affected:
            finding = load_finding("ldap", finding_id)
            format_counted_commentary(
                finding, len(affected), "Domain Controller (DC)", "Domain Controllers (DCs)"
            )
            if finding_id == "LDAP-003":
                affected_results = [
                    result for result in results
                    if result["anonymous_bind"] == "[red]✗ Permitted[/red]"
                ]
                finding.commentary = (
                    finding.commentary.rstrip() + " " + _anonymous_user_summary(affected_results)
                )
            finding.affected_assets.extend(affected)
            findings.append(finding)

    return sorted(results, key=lambda result: result["dc_hostname"]), findings
