"""Assess Winlogon password storage with report-only, partially redacted previews."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import requests
from impacket import nt_errors, system_errors
from impacket.dcerpc.v5 import rrp, scmr
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.nmb import NetBIOSError, NetBIOSTimeout
from impacket.smbconnection import SessionError, SMBConnection
from pypsrp.client import Client
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import WinRMError, WSManFaultError
from pypsrp.powershell import PowerShell, RunspacePool

from ad_kit.checks.smb import _error_code, _rpc

_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_ERRORS = (
    OSError, EOFError, ValueError, DCERPCException, SessionError,
    NetBIOSError, NetBIOSTimeout, requests.RequestException, WinRMError,
)
_UNAVAILABLE = {
    nt_errors.STATUS_OBJECT_NAME_NOT_FOUND,
    nt_errors.STATUS_PIPE_NOT_AVAILABLE,
    system_errors.ERROR_BAD_NETPATH,
    system_errors.RPC_S_SERVER_UNAVAILABLE,
}

# Raw values are returned for restricted evidence, never for console output.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon')
if ($null -eq $key) {
    @{
        password_present = $false
        password = ''
        enabled = $false
    } | ConvertTo-Json -Compress
} else {
    try {
        $password = $key.GetValue('DefaultPassword', $null)
        $present = ($password -is [string] -and $password.Length -gt 0)
        @{
            password_present = $present
            password = $(if ($present) { $password } else { '' })
            enabled = ([string]$key.GetValue('AutoAdminLogon', '') -eq '1')
        } | ConvertTo-Json -Compress
        $password = $null
    } finally {
        $key.Dispose()
    }
}
"""


@dataclass(frozen=True)
class AutoLogonResult:
    password_present: bool
    enabled: bool
    role: str
    method: str
    password_preview: str = ""
    password: str = field(default="", repr=False)


def _password_preview(password: str) -> str:
    return password[:len(password) // 3] + "[REDACTED]" if password else ""


def _audit(evidence: list[str] | None, message: str) -> None:
    if evidence is not None:
        evidence.append(f"[{datetime.now(UTC).isoformat()}]\n{message}")


def _diagnostic(error: Exception) -> str:
    """Do not include exception payloads which could contain registry values."""
    code = _error_code(error)
    if isinstance(error, WSManFaultError) and isinstance(error.code, int):
        code = error.code
    if isinstance(error, requests.HTTPError) and error.response is not None:
        return f"HTTP status {error.response.status_code}"
    detail = "access denied; " if code in {
        nt_errors.STATUS_ACCESS_DENIED, system_errors.ERROR_ACCESS_DENIED, 0x80070005,
    } else ""
    return detail + type(error).__name__ + (f" (code {code:#x})" if code is not None else "")


def _login(username: str, domain: str) -> tuple[str, str]:
    if "\\" in username:
        login_domain, login_user = username.split("\\", 1)
        return login_user, login_domain
    if "@" in username:
        login_user, login_domain = username.rsplit("@", 1)
        return login_user, login_domain
    return username, domain


def _registry_read(
    connection: SMBConnection, role: str, notify: Callable[[str], None],
) -> AutoLogonResult:
    rpc = _rpc(connection, r"\winreg", rrp.MSRPC_UUID_RRP)
    handles = []
    try:
        root = rrp.hOpenLocalMachine(rpc)["phKey"]
        handles.append(root)
        try:
            key = rrp.hBaseRegOpenKey(
                rpc, root, _KEY, samDesired=rrp.KEY_QUERY_VALUE
            )["phkResult"]
        except DCERPCException as error:
            if error.get_error_code() == system_errors.ERROR_FILE_NOT_FOUND:
                return AutoLogonResult(False, False, role, "SMB/RRP")
            raise
        handles.append(key)

        def value(name: str) -> str:
            try:
                value_type, data = rrp.hBaseRegQueryValue(rpc, key, name)
            except DCERPCException as error:
                if error.get_error_code() == system_errors.ERROR_FILE_NOT_FOUND:
                    return ""
                raise
            if value_type != rrp.REG_SZ or not isinstance(data, str):
                raise ValueError("Unexpected Winlogon value type.")
            return data.rstrip("\x00")

        password = value("DefaultPassword")
        enabled = value("AutoAdminLogon") == "1"
        return AutoLogonResult(
            bool(password), enabled, role, "SMB/RRP", _password_preview(password), password
        )
    finally:
        for handle in reversed(handles):
            try:
                rrp.hBaseRegCloseKey(rpc, handle)
            except _ERRORS as error:
                notify(f"{role}: registry handle close failed ({_diagnostic(error)}).")
        try:
            rpc.disconnect()
        except _ERRORS as error:
            notify(f"{role}: registry RPC disconnect failed ({_diagnostic(error)}).")


def _wait_service(rpc, handle, state: int) -> None:
    deadline = time.monotonic() + 15
    while True:
        current = scmr.hRQueryServiceStatus(rpc, handle)["lpServiceStatus"]["dwCurrentState"]
        if current == state:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError("RemoteRegistry did not reach the requested state.")
        time.sleep(0.25)


def _service_retry(
    connection: SMBConnection,
    host: str,
    role: str,
    unavailable: bool,
    confirm: Callable[[str], bool],
    notify: Callable[[str], None],
    service_control: Callable[[str, str], None] | None = None,
    stage: Callable[[str], None] | None = None,
    evidence: list[str] | None = None,
) -> AutoLogonResult | None:
    rpc = None
    manager = service = None
    original_state = original_start = None
    changed_start = started = False
    try:
        approved = False
        if unavailable:
            if stage is not None:
                stage(f"Waiting for service approval ({role})")
            approved = confirm(
                f"{host}: RemoteRegistry is unavailable. Try to enable/start it "
                f"using {role} credentials?"
            )
            if not approved:
                return None
        try:
            if stage is not None:
                stage(f"Inspecting RemoteRegistry service ({role})")
            _audit(evidence, "RPC operations: scmr.hROpenSCManagerW; "
                   "scmr.hROpenServiceW('RemoteRegistry'); scmr.hRQueryServiceStatus; "
                   "scmr.hRQueryServiceConfigW")
            rpc = _rpc(connection, r"\svcctl", scmr.MSRPC_UUID_SCMR)
            manager = scmr.hROpenSCManagerW(
                rpc, dwDesiredAccess=scmr.SC_MANAGER_CONNECT
            )["lpScHandle"]
            service = scmr.hROpenServiceW(
                rpc, manager, "RemoteRegistry\x00",
                dwDesiredAccess=scmr.SERVICE_QUERY_STATUS | scmr.SERVICE_QUERY_CONFIG,
            )["lpServiceHandle"]
            original_state = scmr.hRQueryServiceStatus(
                rpc, service
            )["lpServiceStatus"]["dwCurrentState"]
            original_start = scmr.hRQueryServiceConfigW(
                rpc, service
            )["lpServiceConfig"]["dwStartType"]
        except _ERRORS as error:
            notify(
                f"{host}: {role} cannot inspect RemoteRegistry ({_diagnostic(error)}); "
                "no service changes made."
            )
            return None
        if original_state == scmr.SERVICE_RUNNING:
            return None
        if original_state != scmr.SERVICE_STOPPED:
            notify(f"{host}: RemoteRegistry is transitioning; no service changes made.")
            return None
        if not approved and not confirm(
            f"{host}: RemoteRegistry is stopped or disabled. Try to enable/start it "
            f"using {role} credentials?"
        ):
            return None
        scmr.hRCloseServiceHandle(rpc, service)
        service = None
        service = scmr.hROpenServiceW(
            rpc, manager, "RemoteRegistry\x00",
            dwDesiredAccess=(
                scmr.SERVICE_QUERY_STATUS | scmr.SERVICE_START | scmr.SERVICE_STOP
                | (scmr.SERVICE_CHANGE_CONFIG if original_start == scmr.SERVICE_DISABLED else 0)
            ),
        )["lpServiceHandle"]
        if original_start == scmr.SERVICE_DISABLED:
            if stage is not None:
                stage(f"Enabling RemoteRegistry service ({role})")
            changed_start = True
            try:
                _audit(evidence, "RPC operation: scmr.hRChangeServiceConfigW"
                       "(RemoteRegistry, dwStartType=SERVICE_DEMAND_START)")
                scmr.hRChangeServiceConfigW(rpc, service, dwStartType=scmr.SERVICE_DEMAND_START)
            except DCERPCException:
                changed_start = False
                raise
            configured_start = scmr.hRQueryServiceConfigW(
                rpc, service
            )["lpServiceConfig"]["dwStartType"]
            if configured_start != scmr.SERVICE_DEMAND_START:
                raise ValueError("RemoteRegistry startup configuration was not changed.")
            notify(f"{host}: {role} successfully enabled RemoteRegistry.")
            if service_control is not None:
                service_control(role, "Enabled")
        started = True
        try:
            if stage is not None:
                stage(f"Starting RemoteRegistry service ({role})")
            _audit(evidence, "RPC operation: scmr.hRStartServiceW(RemoteRegistry)")
            scmr.hRStartServiceW(rpc, service)
        except DCERPCException:
            started = False
            raise
        _wait_service(rpc, service, scmr.SERVICE_RUNNING)
        notify(f"{host}: {role} successfully started RemoteRegistry.")
        if service_control is not None:
            service_control(role, "Started")
        if stage is not None:
            stage(f"SMB registry read ({role})")
        _audit(evidence, f"RPC registry query: HKLM\\{_KEY}; "
               "rrp.hBaseRegQueryValue('DefaultPassword'), "
               "rrp.hBaseRegQueryValue('AutoAdminLogon')")
        return _registry_read(connection, role, notify)
    except _ERRORS as error:
        notify(f"{host}: {role} RemoteRegistry attempt failed ({_diagnostic(error)}).")
        return None
    finally:
        if (started or changed_start) and stage is not None:
            stage(f"Restoring RemoteRegistry service ({role})")
        if started or changed_start:
            _audit(evidence, f"Cleanup: restore RemoteRegistry state={original_state}, "
                   f"startup type={original_start}")
        if service is not None:
            if started:
                try:
                    current = scmr.hRQueryServiceStatus(
                        rpc, service
                    )["lpServiceStatus"]["dwCurrentState"]
                    if current != scmr.SERVICE_STOPPED:
                        scmr.hRControlService(rpc, service, scmr.SERVICE_CONTROL_STOP)
                        _wait_service(rpc, service, scmr.SERVICE_STOPPED)
                    _audit(evidence, "Cleanup result: RemoteRegistry stopped")
                except _ERRORS as error:
                    notify(
                        f"{host}: CLEANUP FAILED: restore RemoteRegistry to stopped "
                        f"manually ({_diagnostic(error)})."
                    )
            if changed_start:
                try:
                    scmr.hRChangeServiceConfigW(rpc, service, dwStartType=original_start)
                    _audit(evidence, f"Cleanup result: startup type restored to {original_start}")
                except _ERRORS as error:
                    notify(
                        f"{host}: CLEANUP FAILED: restore RemoteRegistry startup type "
                        f"to {original_start} manually ({_diagnostic(error)})."
                    )
        for handle in (service, manager):
            if handle is not None:
                try:
                    scmr.hRCloseServiceHandle(rpc, handle)
                except _ERRORS as error:
                    notify(f"{host}: service handle close failed ({_diagnostic(error)}).")
        if rpc is not None:
            try:
                rpc.disconnect()
            except _ERRORS as error:
                notify(f"{host}: service RPC disconnect failed ({_diagnostic(error)}).")


def _smb(
    host: str, address: str, domain: str, username: str, password: str, role: str,
    confirm: Callable[[str], bool], notify: Callable[[str], None],
    service_control: Callable[[str, str], None] | None = None,
    stage: Callable[[str], None] | None = None,
    evidence: list[str] | None = None,
) -> AutoLogonResult | None:
    connection = None
    try:
        if stage is not None:
            stage(f"SMB registry read ({role})")
        _audit(evidence, f"SMB operation: SMBConnection(remoteName={host!r}, "
               f"remoteHost={address!r}, timeout=10).login(username={username!r}, "
               f"domain={domain!r}, password=[REDACTED])")
        connection = SMBConnection(host, address, timeout=10)
        login_user, login_domain = _login(username, domain)
        connection.login(login_user, password, login_domain)
        if connection.isGuestSession():
            notify(f"{host}: {role} SMB login mapped to Guest; not assessed.")
            return None
        try:
            _audit(evidence, f"RPC operations: rrp.hOpenLocalMachine; "
                   f"rrp.hBaseRegOpenKey({ _KEY!r}, samDesired=KEY_QUERY_VALUE); "
                   "rrp.hBaseRegQueryValue('DefaultPassword'); "
                   "rrp.hBaseRegQueryValue('AutoAdminLogon')")
            return _registry_read(connection, role, notify)
        except _ERRORS as error:
            notify(f"{host}: {role} SMB registry read failed ({_diagnostic(error)}).")
            return _service_retry(
                connection, host, role, _error_code(error) in _UNAVAILABLE,
                confirm, notify, service_control, stage, evidence,
            )
    except _ERRORS as error:
        notify(f"{host}: {role} SMB connection/login failed ({_diagnostic(error)}).")
        return None
    finally:
        if connection is not None:
            try:
                connection.close()
            except _ERRORS as error:
                notify(f"{host}: SMB close failed ({_diagnostic(error)}).")


def _winrm(
    host: str, address: str, domain: str, username: str, password: str, role: str,
    notify: Callable[[str], None],
    stage: Callable[[str], None] | None = None,
    evidence: list[str] | None = None,
) -> AutoLogonResult | None:
    login_user, login_domain = _login(username, domain)
    for ssl, port in ((True, 5986), (False, 5985)):
        client = None
        try:
            if stage is not None:
                stage(f"WinRM registry read ({role}, {'HTTPS' if ssl else 'HTTP'}/{port})")
            _audit(evidence, f"WinRM endpoint: {'https' if ssl else 'http'}://"
                   f"{host if ssl else address}:{port}/wsman\n"
                   f"Account: {login_domain}\\{login_user}\nAuthentication: NTLM\n"
                   f"PowerShell script:\n{_SCRIPT}")
            client = Client(
                host if ssl else address,
                username=f"{login_domain}\\{login_user}", password=password,
                auth="ntlm", ssl=ssl, port=port, cert_validation=True,
                encryption="always", connection_timeout=10, operation_timeout=10,
                read_timeout=15,
            )
            with RunspacePool(client.wsman) as pool:
                powershell = PowerShell(pool)
                powershell.add_script(_SCRIPT)
                powershell.add_cmdlet("Out-String").add_parameter("Stream")
                deadline = time.monotonic() + 30
                powershell.begin_invoke()
                while powershell.state == PSInvocationState.RUNNING:
                    if time.monotonic() >= deadline:
                        powershell.stop()
                        raise TimeoutError("Remote registry query exceeded its deadline.")
                    powershell.poll_invoke(timeout=5)
                if (
                    powershell.state != PSInvocationState.COMPLETED
                    or powershell.had_errors
                ):
                    _audit(evidence, "PowerShell result: failed\nError stream:\n"
                           + "\n".join(str(error) for error in powershell.streams.error))
                    raise ValueError("Remote PowerShell registry query failed.")
                output = "\n".join(powershell.output)
                _audit(evidence, "PowerShell result: completed\nOutput:\n" + output)
            data = json.loads(output)
            if (
                not isinstance(data, dict)
                or type(data.get("password_present")) is not bool
                or type(data.get("enabled")) is not bool
                or not isinstance(data.get("password"), str)
                or set(data) != {"password_present", "enabled", "password"}
                or data["password_present"] != bool(data["password"])
            ):
                raise ValueError("Invalid registry assessment response.")
            return AutoLogonResult(
                data["password_present"], data["enabled"], role,
                f"WinRM {'HTTPS' if ssl else 'HTTP'}/{port}",
                _password_preview(data["password"]), data["password"],
            )
        except _ERRORS as error:
            notify(
                f"{host}: {role} WinRM {'HTTPS' if ssl else 'HTTP'}/{port} "
                f"failed ({_diagnostic(error)})."
            )
        finally:
            if client is not None:
                try:
                    client.wsman.close()
                except _ERRORS as error:
                    notify(f"{host}: WinRM close failed ({_diagnostic(error)}).")
    return None


def autologon_check(
    host: str, address: str, domain: str,
    standard_user: tuple[str, str] | None, domain_admin: tuple[str, str] | None,
    confirm: Callable[[str], bool], notify: Callable[[str], None],
    service_control: Callable[[str, str], None] | None = None,
    stage: Callable[[str], None] | None = None,
    evidence: list[str] | None = None,
) -> AutoLogonResult | None:
    """Stop at the first completed assessment, including a negative result."""
    original_notify, original_stage = notify, stage

    def notify(message: str) -> None:
        _audit(evidence, "Diagnostic: " + message)
        original_notify(message)

    def stage(message: str) -> None:
        _audit(evidence, "Stage: " + message)
        if original_stage is not None:
            original_stage(message)

    for role, credentials in (
        ("Standard User", standard_user), ("Domain Administrator", domain_admin),
    ):
        if credentials is None:
            continue
        username, password = credentials
        result = _smb(
            host, address, domain, username, password, role, confirm, notify, service_control,
            stage, evidence,
        )
        if result is not None:
            return result
        result = _winrm(host, address, domain, username, password, role, notify, stage, evidence)
        if result is not None:
            return result
    notify(
        f"{host}: Winlogon password storage not assessed; "
        "no credential finding or coverage gap will be reported."
    )
    return None
