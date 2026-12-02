"""NoPAC vulnerability assessment using direct Impacket Kerberos requests."""

from typing import Literal, TypedDict

from impacket.krb5 import constants
from impacket.krb5.crypto import InvalidChecksum
from impacket.krb5.kerberosv5 import KerberosError, SessionKeyDecryptionError, getKerberosTGT
from impacket.krb5.types import Principal

from ad_kit.core.checks import CheckEvidence, append_captured_evidence, get_evidence_dir
from ad_kit.core.finding import Finding
from ad_kit.core.findings import load_finding
from ad_kit.core.util import track_items
from ad_kit.reporting.results import record_incomplete

_AUTH_FAILURE_CODES = {
    constants.ErrorCodes.KDC_ERR_PREAUTH_FAILED.value,
    constants.ErrorCodes.KDC_ERR_CLIENT_REVOKED.value,
    constants.ErrorCodes.KDC_ERR_C_PRINCIPAL_UNKNOWN.value,
}

_ERRORS = (
    SessionKeyDecryptionError,
    InvalidChecksum,
    OSError,
    EOFError,
    ValueError,
    UnicodeError,
)


class NoPACResult(TypedDict):
    dc_ip: str
    with_pac_size: int | None
    without_pac_size: int | None
    status: Literal["Vulnerable", "Not vulnerable", "Unable to assess"]


def _username(username: str) -> str:
    if "\\" in username:
        return username.rsplit("\\", 1)[-1]
    if "@" in username:
        return username.rsplit("@", 1)[0]
    return username


def _redact(text: str, *secrets: str) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


def _evidence(name: str, details: list[str], password: str = "") -> None:
    output = _redact("\n".join(details), password)
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(name, [], output, "")])


def _tgt_size(
    username: str, password: str, domain: str, dc_ip: str, *, with_pac: bool
) -> int:
    """Request a Kerberos TGT and return the encoded ticket length."""
    tgt, _cipher, _old_key, _session_key = getKerberosTGT(
        Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value),
        password,
        domain,
        "",
        "",
        kdcHost=dc_ip,
        requestPAC=with_pac,
    )
    return len(tgt)


def nopac_check(
    dc_ips: list[str],
    username: str,
    password: str,
    domain: str,
) -> tuple[list[NoPACResult], list[Finding]]:
    """Compare PAC and non-PAC TGT responses from each discovered Domain Controller."""

    user = _username(username)
    realm = domain.rstrip(".")
    results: list[NoPACResult] = []
    auth_error: str | None = None

    for dc_ip in track_items(dc_ips, "NoPAC domain controllers"):
        details = [
            f"Target DC: {dc_ip}",
            "Method: Kerberos AS-REQ with and without a requested PAC "
            "(Impacket getKerberosTGT)",
        ]
        with_pac_size = None
        without_pac_size = None
        errors: list[str] = []

        if auth_error is not None:
            errors.append(
                "Skipped: the KDC rejected the supplied credentials in a prior request."
            )
            details.append(
                "Skipped: the KDC already rejected the supplied credentials; no "
                "request was sent to this domain controller."
            )
        else:
            for include_pac, label in ((True, "with PAC"), (False, "without PAC")):
                try:
                    size = _tgt_size(user, password, realm, dc_ip, with_pac=include_pac)
                except KerberosError as exc:
                    reason = _redact(f"TGT {label} request failed: {exc}", password)
                    errors.append(reason)
                    details.append(f"Error: {reason}")
                    if exc.getErrorCode() in _AUTH_FAILURE_CODES:
                        auth_error = reason
                        details.append(
                            "Skipping remaining ticket requests: the KDC rejected "
                            "the supplied credentials."
                        )
                        break
                except _ERRORS as exc:
                    reason = _redact(
                        f"TGT {label} request failed ({type(exc).__name__}): {exc}",
                        password,
                    )
                    errors.append(reason)
                    details.append(f"Error: {reason}")
                else:
                    details.append(f"TGT {label} size {size}")
                    if include_pac:
                        with_pac_size = size
                    else:
                        without_pac_size = size

        if with_pac_size is not None and without_pac_size is not None:
            status: Literal["Vulnerable", "Not vulnerable", "Unable to assess"] = (
                "Vulnerable" if without_pac_size < with_pac_size else "Not vulnerable"
            )
        else:
            status = "Unable to assess"
            record_incomplete(
                "NoPAC", dc_ip, "; ".join(errors) or "Unable to assess ticket responses"
            )

        details.append(f"Result: {nopac_status_label(status)}")
        _evidence(f"nopac-{dc_ip.replace(':', '-')}", details, password)
        results.append({
            "dc_ip": dc_ip,
            "with_pac_size": with_pac_size,
            "without_pac_size": without_pac_size,
            "status": status,
        })

    vulnerable_results = [
        result for result in results if result["status"] == "Vulnerable"
    ]
    findings: list[Finding] = []

    if vulnerable_results:
        finding = load_finding("nopac", "NOPAC-001")
        finding.commentary = finding.commentary.format(operator=username)
        finding.commentary_note_after_evidence = True
        finding.evidence_in_commentary = True
        finding.show_affected_assets = False
        finding.show_evidence_heading = False
        for result in vulnerable_results:
            finding.affected_assets.append(result["dc_ip"])
            finding.evidence.append(
                f"{result['dc_ip']} returned a TGT of "
                f"{result['with_pac_size']} bytes with a PAC and "
                f"{result['without_pac_size']} bytes without a PAC."
            )
        findings.append(finding)

    return results, findings


def nopac_status_label(status: Literal["Vulnerable", "Not vulnerable", "Unable to assess"]) -> str:
    return {
        "Vulnerable": "Indicator observed",
        "Not vulnerable": "Indicator not observed",
        "Unable to assess": "Unable to assess",
    }[status]