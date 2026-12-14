"""SMB configuration, anonymous enumeration and read-only share probes."""

import errno
import ipaddress
import struct
from typing import NotRequired, TypedDict

import dns.exception
import dns.resolver
from impacket import nt_errors, smb, smb3structs, system_errors
from impacket.dcerpc.v5 import samr, srvs, transport
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.nmb import ERRCLASS_OS, NetBIOSError, NetBIOSTimeout
from impacket.smbconnection import SessionError, SMBConnection

from ad_kit.core.checks import CheckEvidence, append_captured_evidence, get_evidence_dir
from ad_kit.core.exceptions import CheckExecutionError
from ad_kit.core.util import escape_evidence_value, parallel_items, unique_hosts


class ShareAccess(TypedDict):
    name: str
    permissions: tuple[str, ...]
    server_guid: NotRequired[str]
    server_name: NotRequired[str]


class NoHostAddressRecords(ValueError):
    """The selected DNS server confirmed that a host has no A or AAAA records."""


_ERRORS = (
    OSError, EOFError, ValueError, UnicodeError, KeyError, TypeError, IndexError,
    struct.error, NetBIOSError, NetBIOSTimeout, SessionError, DCERPCException,
    dns.exception.DNSException,
)
_DENIED = {nt_errors.STATUS_ACCESS_DENIED, system_errors.ERROR_ACCESS_DENIED}
_LOGIN_DENIED = {
    nt_errors.STATUS_LOGON_FAILURE, nt_errors.STATUS_ACCESS_DENIED,
    nt_errors.STATUS_ACCOUNT_RESTRICTION, nt_errors.STATUS_NO_SUCH_USER,
    nt_errors.STATUS_ACCOUNT_DISABLED, nt_errors.STATUS_ACCOUNT_LOCKED_OUT,
    nt_errors.STATUS_LOGON_TYPE_NOT_GRANTED,
}


def _error_code(error: Exception) -> int | None:
    if isinstance(error, SessionError):
        return error.getErrorCode()
    if isinstance(error, DCERPCException):
        return error.get_error_code()
    return None


def _connection_reset(error: Exception) -> bool:
    if isinstance(error, NetBIOSError):
        return error.error_class == ERRCLASS_OS and error.error_code == errno.ECONNRESET
    return isinstance(error, OSError) and error.errno == errno.ECONNRESET


def _evidence(name: str, lines: list[str], password: str = "") -> None:
    output = "\n".join(lines)
    if password:
        output = output.replace(password, "[REDACTED]")
    (get_evidence_dir() / f"{name}.txt").write_text(output + "\n", encoding="utf-8")
    append_captured_evidence([CheckEvidence(name, [], output, "")])


def _resolve_host(host: str, dc_ip: str, domain: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [str(ipaddress.ip_address(dc_ip))]
    resolver.timeout = 2
    resolver.lifetime = 3
    name = host if "." in host or not domain else f"{host}.{domain}"
    for record_type in ("A", "AAAA"):
        try:
            answers = resolver.resolve(name, record_type, search=False)
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN as error:
            raise NoHostAddressRecords(f"No DNS records for {name}.") from error
        return str(ipaddress.ip_address(answers[0].address))
    raise NoHostAddressRecords(f"No A or AAAA records returned for {name}.")


def filter_hosts_without_dns(
    hosts: list[str], dc_ip: str, domain: str,
) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    """Skip only hosts whose DNS lookup confirms no address records."""
    targets = unique_hosts(hosts)

    def check(host: str) -> tuple[str, str | None]:
        try:
            _resolve_host(host, dc_ip, domain)
        except NoHostAddressRecords:
            return "missing", None
        except _ERRORS as error:
            return "error", str(error)
        return "present", None

    checks = parallel_items(targets, "Checking host DNS records", check)
    included = [host for host, (status, _) in zip(targets, checks) if status != "missing"]
    missing = [host for host, (status, _) in zip(targets, checks) if status == "missing"]
    errors = [
        (host, error) for host, (status, error) in zip(targets, checks)
        if status == "error" and error is not None
    ]
    return included, missing, errors


def _signing_required(connection: SMBConnection) -> bool:
    dialect = connection.getDialect()
    if dialect != smb.SMB_DIALECT and dialect >= smb3structs.SMB2_DIALECT_30:
        mode = connection.getSMBServer()._Connection["ServerSecurityMode"]
        return bool(mode & smb3structs.SMB2_NEGOTIATE_SIGNING_REQUIRED)
    return bool(connection.isSigningRequired())


def _null_or_guest(connection: SMBConnection) -> tuple[bool | None, bool]:
    if connection.isGuestSession():
        return None, True
    if connection.getDialect() == smb.SMB_DIALECT:
        return True, False
    flags = connection.getSMBServer()._Session["SessionFlags"]
    return (True if flags & smb3structs.SMB2_SESSION_FLAG_IS_NULL else None), False


def _rpc(connection: SMBConnection, pipe: str, interface: bytes):
    rpc = transport.SMBTransport(
        connection.getRemoteName(), remote_host=connection.getRemoteHost(),
        filename=pipe, smb_connection=connection,
    ).get_dce_rpc()
    rpc.connect()
    try:
        rpc.bind(interface)
    except _ERRORS:
        rpc.disconnect()
        raise
    return rpc


def _page(call, context: int, more_code: int):
    try:
        response = call(context)
    except DCERPCException as error:
        if error.get_error_code() != more_code or error.get_packet() is None:
            raise
        response = error.get_packet()
    status = response["ErrorCode"]
    if status not in (0, more_code):
        raise DCERPCException(error_code=status, packet=response)
    return response, status == more_code


def _share_names(
    connection: SMBConnection,
) -> tuple[list[tuple[str, int]], str | None, bool]:
    shares: list[tuple[str, int]] = []
    rpc = None
    error_message = None
    denied = False
    try:
        rpc = _rpc(connection, r"\srvsvc", srvs.MSRPC_UUID_SRVS)
        context = 0
        while True:
            response, more = _page(
                lambda resume: srvs.hNetrShareEnum(
                    rpc, 1, resumeHandle=resume,
                    serverName="\\\\" + connection.getRemoteHost(),
                ),
                context, system_errors.ERROR_MORE_DATA,
            )
            entries = response["InfoStruct"]["ShareInfo"]["Level1"]["Buffer"]
            for entry in entries if entries != 0 else []:
                shares.append((entry["shi1_netname"].rstrip("\x00"), entry["shi1_type"]))
            if not more:
                break
            next_context = response["ResumeHandle"]
            if next_context == context:
                raise ValueError("Share enumeration did not advance.")
            context = next_context
    except _ERRORS as error:
        denied = _error_code(error) in _DENIED and not shares
        if not denied:
            error_message = f"Share enumeration failed: {error}"
    finally:
        if rpc is not None:
            try:
                rpc.disconnect()
            except _ERRORS as error:
                disconnect_error = f"Share RPC disconnect failed: {error}"
                error_message = (
                    f"{error_message}; {disconnect_error}" if error_message else disconnect_error
                )
    return shares, error_message, denied


def _user_names(connection: SMBConnection) -> tuple[list[str], str | None, bool]:
    users: list[str] = []
    rpc = None
    error_message = None
    denied = False
    try:
        rpc = _rpc(connection, r"\samr", samr.MSRPC_UUID_SAMR)
        server = samr.hSamrConnect2(rpc)["ServerHandle"]
        domains = []
        context = 0
        while True:
            response, more = _page(
                lambda resume: samr.hSamrEnumerateDomainsInSamServer(
                    rpc, server, enumerationContext=resume
                ),
                context, nt_errors.STATUS_MORE_ENTRIES,
            )
            buffer = response["Buffer"]
            entries = buffer["Buffer"] if buffer != 0 else []
            domains.extend(entry["Name"] for entry in (entries if entries != 0 else []))
            if not more:
                break
            next_context = response["EnumerationContext"]
            if next_context == context:
                raise ValueError("Domain enumeration did not advance.")
            context = next_context
        domains = [name for name in domains if name.casefold() != "builtin"]
        if len(domains) != 1:
            raise ValueError(f"SAMR returned {len(domains)} non-Builtin domains.")
        sid = samr.hSamrLookupDomainInSamServer(rpc, server, domains[0])["DomainId"]
        domain = samr.hSamrOpenDomain(rpc, server, domainId=sid)["DomainHandle"]
        context = 0
        while True:
            response, more = _page(
                lambda resume: samr.hSamrEnumerateUsersInDomain(
                    rpc, domain, enumerationContext=resume
                ),
                context, nt_errors.STATUS_MORE_ENTRIES,
            )
            buffer = response["Buffer"]
            entries = buffer["Buffer"] if buffer != 0 else []
            users.extend(entry["Name"] for entry in (entries if entries != 0 else []))
            if not more:
                break
            next_context = response["EnumerationContext"]
            if next_context == context:
                raise ValueError("User enumeration did not advance.")
            context = next_context
    except _ERRORS as error:
        denied = _error_code(error) in _DENIED and not users
        if not denied:
            error_message = f"User enumeration failed: {error}"
    finally:
        if rpc is not None:
            try:
                rpc.disconnect()
            except _ERRORS as error:
                disconnect_error = f"User RPC disconnect failed: {error}"
                error_message = (
                    f"{error_message}; {disconnect_error}" if error_message else disconnect_error
                )
    return users, error_message, denied


def _share_permissions(
    connection: SMBConnection, name: str, share_type: int
) -> tuple[tuple[str, ...], list[str]]:
    permissions: list[str] = []
    errors = []
    try:
        connection.listPath(name, "*")
        permissions.append("READ")
    except _ERRORS as error:
        if _error_code(error) not in _DENIED:
            errors.append(f"{name}: read probe failed: {error}")
    if share_type & srvs.STYPE_MASK != srvs.STYPE_DISKTREE:
        return tuple(permissions), errors

    checks = (
        (smb3structs.GENERIC_WRITE, "WRITE"),
        (smb3structs.FILE_ADD_FILE, "WRITE"),
        (smb3structs.FILE_ADD_SUBDIRECTORY, "WRITE (SUBDIR)"),
        (smb3structs.WRITE_DAC, "WRITE (ACL)"),
        (smb3structs.WRITE_OWNER, "WRITE (ACL)"),
    )
    tree = None
    try:
        tree = connection.connectTree(name)
        for mask, label in checks:
            if label in permissions:
                continue
            try:
                handle = connection.openFile(
                    tree, "\\", desiredAccess=mask,
                    shareMode=(
                        smb3structs.FILE_SHARE_READ | smb3structs.FILE_SHARE_WRITE
                        | smb3structs.FILE_SHARE_DELETE
                    ),
                    creationDisposition=smb3structs.FILE_OPEN,
                    fileAttributes=0,
                    creationOption=(
                        smb3structs.FILE_DIRECTORY_FILE
                        | smb3structs.FILE_SYNCHRONOUS_IO_NONALERT
                    ),
                )
            except _ERRORS as error:
                if _error_code(error) not in _DENIED:
                    errors.append(f"{name}: {label} probe failed: {error}")
            else:
                permissions.append(label)
                try:
                    connection.closeFile(tree, handle)
                except _ERRORS as error:
                    errors.append(f"{name}: SMB handle close failed: {error}")
    except _ERRORS as error:
        if _error_code(error) not in _DENIED:
            errors.append(f"{name}: share connection failed: {error}")
    finally:
        if tree is not None:
            try:
                connection.disconnectTree(tree)
            except _ERRORS as error:
                errors.append(f"{name}: share disconnect failed: {error}")
    if "WRITE" in permissions:
        permissions = [
            item for item in permissions if item not in ("WRITE (SUBDIR)", "WRITE (ACL)")
        ]
    return tuple(permissions), errors


def _share_server_identity(connection: SMBConnection) -> tuple[str, str] | None:
    if connection.getDialect() == smb.SMB_DIALECT:
        return None
    guid = connection.getSMBServer()._Connection["ServerGuid"]
    if not isinstance(guid, bytes) or len(guid) != 16:
        raise ValueError("SMB negotiation returned an invalid server GUID.")
    if not any(guid):
        return None
    name = connection.getServerDNSHostName().strip().rstrip(".")
    if not name:
        return None
    return guid.hex(), name.upper()


def smb_share_access_check(
    host: str, dc_ip: str, username: str, password: str, domain: str = "",
) -> tuple[list[ShareAccess], list[str]]:
    """Assess share permissions using existing-object opens only."""
    name = f"smb-share-access-{host}"
    lines = [f"Target: {host}", "Method: authenticated SMB and SRVS RPC; no files created"]
    shares: list[ShareAccess] = []
    errors: list[str] = []
    connection = None
    try:
        address = _resolve_host(host, dc_ip, domain)
        try:
            connection = SMBConnection(host, address, timeout=10)
        except Exception as error:
            raise OSError(f"SMB connection failed: {error}") from error
        if "\\" in username:
            login_domain, login_user = username.split("\\", 1)
        elif "@" in username:
            login_user, login_domain = username.rsplit("@", 1)
        else:
            login_user, login_domain = username, domain
        connection.login(login_user, password, login_domain)
        if connection.isGuestSession():
            raise ValueError("Standard User login was mapped to a Guest session.")
        if (
            connection.getDialect() != smb.SMB_DIALECT
            and connection.getSMBServer()._Session["SessionFlags"]
            & smb3structs.SMB2_SESSION_FLAG_IS_NULL
        ):
            raise ValueError("Standard User login was mapped to a null session.")
        identity = None
        try:
            identity = _share_server_identity(connection)
        except _ERRORS as error:
            errors.append(f"SMB server identity could not be confirmed: {error}")
        if identity:
            lines.extend([
                f"SMB server: {escape_evidence_value(identity[1])}",
                f"SMB server GUID: {identity[0]}",
            ])
        else:
            lines.append("SMB server identity: unavailable; aliases kept separate")
        entries, error, denied = _share_names(connection)
        if error:
            errors.append(error)
        if denied:
            errors.append("Share enumeration was denied.")
        for share_name, share_type in entries:
            permissions, probe_errors = _share_permissions(connection, share_name, share_type)
            errors.extend(probe_errors)
            if permissions:
                share: ShareAccess = {"name": share_name, "permissions": permissions}
                if identity:
                    share["server_guid"], share["server_name"] = identity
                shares.append(share)
            reported = ", ".join(permissions) or "none confirmed"
            lines.append(f"Share: {share_name}; permissions: {reported}")
    except _ERRORS as error:
        errors.append(f"Share access check failed: {error}")
    finally:
        if connection is not None:
            try:
                connection.close()
            except _ERRORS as error:
                errors.append(f"SMB connection close failed: {error}")
    errors = [error.replace(password, "[REDACTED]") if password else error for error in errors]
    lines.extend(f"Error: {error}" for error in errors)
    if not shares and not errors:
        lines.append("Result: no accessible shares confirmed")
    _evidence(name, lines, password)
    return shares, errors


def smb_configuration_check(
    host: str, dc_ip: str, *, enumerate_users: bool = False, domain: str = "",
) -> dict:
    """Negotiate SMB and test empty-credential enumeration on the same session."""
    name = f"smb-{host}"
    lines = [f"Target: {host}", "Method: Impacket SMB negotiation and empty-credential login"]
    unknown = "[yellow]⚠ Unknown[/yellow]"
    signing = smbv1 = unknown
    null_auth: bool | None = None
    guest_auth = False
    empty_auth = False
    anonymous_shares: int | None = None
    anonymous_users: int | None = None
    shares_complete = False
    users_complete = False
    configuration_incomplete: list[str] = []
    incomplete: list[str] = []
    connection = None
    legacy = None
    try:
        address = _resolve_host(host, dc_ip, domain)
        try:
            connection = SMBConnection(host, address, timeout=10)
        except Exception as error:
            raise OSError(f"SMB connection failed: {error}") from error
        try:
            required = _signing_required(connection)
            signing = "[green]✓ Enabled[/green]" if required else "[red]✗ Disabled[/red]"
            lines.append(f"SMB signing required: {'yes' if required else 'no'}")
        except _ERRORS as error:
            lines.append(f"SMB signing assessment failed: {error}")
        try:
            legacy = SMBConnection(host, address, preferredDialect=smb.SMB_DIALECT, timeout=10)
        except _ERRORS as error:
            if _error_code(error) == nt_errors.STATUS_NOT_SUPPORTED:
                smbv1 = "[green]✓ Disabled[/green]"
                lines.append(f"SMBv1 negotiation rejected: {error}")
            elif _connection_reset(error):
                smbv1 = "[green]✓ Disabled[/green]"
                lines.append(
                    f"SMBv1 negotiation reset: {error} (treated as disabled)"
                )
            else:
                lines.append(f"SMBv1 negotiation inconclusive: {error}")
        else:
            smbv1 = "[red]✗ Enabled[/red]"
            lines.append("SMBv1 negotiation: accepted")
        try:
            connection.login("", "")
        except _ERRORS as error:
            if _error_code(error) in _LOGIN_DENIED:
                null_auth = False
                lines.append(f"Empty-credential login denied: {error}")
            else:
                lines.append(f"Empty-credential login inconclusive: {error}")
        else:
            empty_auth = True
            null_auth, guest_auth = _null_or_guest(connection)
            lines.append(
                "Empty-credential session: " + (
                    "Guest" if guest_auth else "null" if null_auth else "unverified"
                )
            )
            enumeration_connection = connection
            if null_auth is None and not guest_auth and legacy is not None:
                try:
                    legacy.login("", "")
                    legacy_null, legacy_guest = _null_or_guest(legacy)
                except _ERRORS as error:
                    lines.append(f"SMBv1 empty-credential login failed: {error}")
                else:
                    if legacy_null or legacy_guest:
                        null_auth, guest_auth = legacy_null, legacy_guest
                        enumeration_connection = legacy
                        lines.append(
                            f"SMBv1 empty-credential session: {'Guest' if guest_auth else 'null'}"
                        )
            if empty_auth:
                entries, share_error, share_denied = _share_names(enumeration_connection)
                anonymous_shares = len(entries) if entries or not share_error else None
                shares_complete = not share_error
                enumeration = [
                    f"Target: {host}",
                    "Session: SMB login with empty username and password ("
                    + ("Guest" if guest_auth else "null" if null_auth else "identity unverified")
                    + ")",
                    "",
                    "Method: SRVS RPC share-name enumeration",
                    "Shares:",
                    *(f"  {escape_evidence_value(entry[0])}" for entry in entries),
                ]
                if share_error:
                    incomplete.append(share_error)
                    enumeration.append(f"Error: {share_error}")
                elif share_denied:
                    enumeration.append("Result: share enumeration denied")
                if enumerate_users:
                    users, user_error, user_denied = _user_names(enumeration_connection)
                    anonymous_users = len(users) if users or not user_error else None
                    users_complete = not user_error
                    enumeration.extend(["", "Method: SAMR RPC account enumeration", "Users:"])
                    enumeration.extend(f"  {escape_evidence_value(user)}" for user in users)
                    if user_error:
                        incomplete.append(user_error)
                        enumeration.append(f"Error: {user_error}")
                    elif user_denied:
                        enumeration.append("Result: user enumeration denied")
                _evidence(f"smb-anonymous-enumeration-{host}", enumeration)
    except _ERRORS as error:
        lines.append(f"Error: {error}")
        _evidence(name, lines)
        raise CheckExecutionError(name, [], stderr=str(error)) from error
    finally:
        if legacy is not None:
            try:
                legacy.close()
            except _ERRORS as error:
                lines.append(f"SMBv1 connection close failed: {error}")
                configuration_incomplete.append(f"SMBv1 connection close failed: {error}")
        if connection is not None:
            try:
                connection.close()
            except _ERRORS as error:
                lines.append(f"SMB connection close failed: {error}")
                configuration_incomplete.append(f"SMB connection close failed: {error}")
    _evidence(name, lines)
    return {
        "host": host, "signing": signing, "smbv1": smbv1,
        "null_auth": null_auth, "guest_auth": guest_auth, "empty_auth": empty_auth,
        "anonymous_shares": anonymous_shares, "anonymous_shares_complete": shares_complete,
        "anonymous_users": anonymous_users, "anonymous_users_complete": users_complete,
        "configuration_incomplete": configuration_incomplete,
        "anonymous_incomplete": incomplete,
    }
