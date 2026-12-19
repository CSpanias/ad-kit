# AutoLogon Check

Checks whether supplied accounts can read plaintext Windows AutoLogon passwords
or enable/start the `RemoteRegistry` service on discovered hosts.

```bash
ad-kit check autologon
```

!!! info "Prerequisite"
    Requires valid Standard User credentials or supplied Domain Administrator
    credentials. Host inventory from `ad-kit enum` expands coverage beyond
    known Domain Controllers.

## What it checks

The check assesses discovered domain computers and Domain Controllers (DCs) for a
nonempty `DefaultPassword` in
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`.
It also runs in the full assessment; use `--exclude autologon` to omit it.
Without computer inventory, only known Domain Controllers are assessed.

For each host, the check attempts:

1. Standard User registry access through Server Message Block (SMB) and
   Remote Registry Remote Procedure Call (RPC).
2. Standard User local registry access through PowerShell over Windows Remote
   Management (WinRM).
3. Supplied Domain Administrator credentials over SMB, then WinRM, only if
   the Standard User routes could not complete.

A completed query without a stored password stops the fallback chain.
If only Domain Administrator credentials were supplied, the privileged stage
can run independently.

## Service changes and progress

When `RemoteRegistry` is stopped or disabled, a separate prompt asks permission
to enable/start it using the account for that stage, defaulting to yes.
Standard User and Domain Administrator attempts require independent approval.
The original service state and startup configuration must be readable before
any changes are made. The check attempts to restore both afterward and prints
cleanup failures requiring manual action. Queries and prompts run sequentially.
The live progress display is suspended during service approval, restoring normal
terminal input and cursor visibility. The question has a blank line before and
after the response; progress resumes once the question is answered.
The live progress description identifies the active stage, including SMB registry
reads, `RemoteRegistry` inspection, enable/start/restore operations, and WinRM
registry reads with the account role and port. Diagnostics are printed above
the live bar, with blank lines separating them.

## Probes and evidence

SMB queries use `Impacket`'s
[`rrp`](https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/rrp.py)
registry API. Approved service changes use its
[`scmr`](https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/scmr.py)
Service Control Manager API. These are direct protocol operations, not NetExec
shell commands.

WinRM runs a read-only PowerShell registry query using
[`pypsrp`](https://github.com/jborean93/pypsrp). It attempts HTTPS on port 5986
with certificate validation, then HTTP on
port 5985 with NTLM message encryption.
Failure diagnostics name the failed transport and port; a failed HTTPS attempt
does not imply that HTTP also failed. Completion messages, report evidence and
raw transcripts identify the successful route as `WinRM HTTPS/5986` or
`WinRM HTTP/5985`.
HTTPS uses the target hostname, which must resolve locally and match a trusted
certificate; HTTP uses the address resolved through the assessment DC.
Transport timeouts are bounded; service-state transitions are limited to
15 seconds and PowerShell execution has a 30-second polling deadline.
WinRM requires remote PowerShell access but not `RemoteRegistry`.
The registry query is read-only and does not change AutoLogon configuration.

Each `ad-kit/evidence/autologon-<host>.txt` file records UTC timestamps, the
PowerShell script or registry/service RPC operations, returned output, errors,
service changes and restoration results. An evidence file is saved even if no
route completes. Supplied authentication passwords are redacted.

A stored password is reported even when AutoLogon is disabled. The report's
evidence table shows the first third of the password, rounded down, followed by
`[REDACTED]`.
Passwords shorter than three characters are fully redacted. Console diagnostics
omit even this preview. The full password is saved only in the per-host
evidence file for manual follow-up, with owner-only
permissions on systems supporting POSIX modes. Passwords are not automatically
tested or reused. Protect the raw evidence as credential material, and treat
the report as sensitive because it contains partial passwords.
Successful queries explicitly print the password-presence status and AutoLogon
enabled status separately. A disabled AutoLogon setting does not imply that
the password value is absent.

## How it works

Windows can
[automate logon by storing credentials in the Winlogon registry key](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon).
The check reads `DefaultPassword` and `AutoAdminLogon` independently: a disabled
AutoLogon setting does not remove a stored password.

The SMB route depends on remote-registry access. The WinRM route reads the same
key locally on the host through a PowerShell session, using the authenticated
account's permissions. WinRM access does not itself establish local administrator
membership; it depends on the host's
[remote-management configuration](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management).

This is a limited Winlogon storage check. It does not extract Local Security
Authority (LSA) secrets used by
[Sysinternals Autologon](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon),
so an absent registry password is not proof that AutoLogon credentials are absent
in every storage mechanism.

## Why it matters

A readable plaintext password can expose an account used on the host or other
systems. Privileged-only access establishes unnecessary credential storage, not
demonstrated Standard User exposure. Independently, unexpected permission to
enable/start `RemoteRegistry` can make remote registry access available where it
was previously disabled or stopped.

## Findings

| Finding ID | Title |
|------------|-------|
| AUTOLOGON-001 | Winlogon Password Readable by Standard User |
| AUTOLOGON-002 | Plaintext Winlogon Password Storage |
| AUTOLOGON-003 | Standard User RemoteRegistry Service Control |

`AUTOLOGON-001` requires a successful Standard User read of a nonempty password.
`AUTOLOGON-002` requires a successful privileged read of a nonempty password;
it does not claim Standard User exposure.

`AUTOLOGON-003` is created only when Standard User credentials actually enable
`RemoteRegistry` (confirmed by querying its startup configuration) or start it
(confirmed by querying its
running state). Approval, denied attempts, and DA service changes alone do not
create this finding. It remains reportable even if the subsequent registry
query fails or finds no password, and does not claim credential exposure.

Unsuccessful routes are omitted from findings but retained as console diagnostics
and raw evidence. If all routes fail,
no credential finding or coverage gap is recorded, and the result is not labelled clean.
Any independently confirmed Standard User service-control finding is retained.

## Example

[Pentest Journeys - Sauna: NXC's reg-winlogon](https://x7331.gitbook.io/boxes/boxes/easy/sauna#nxcs-reg-winlogon)
illustrates the risk of an AutoLogon password exposed during an Active Directory
assessment. It is an example, not a required host configuration: ad-kit assesses
discovered hosts and supplied accounts without Sauna-specific assumptions.
NetExec's module and ad-kit's fallback chain have different access requirements
and implementation details.

## Tooling

- [Impacket](https://github.com/fortra/impacket): SMB registry queries and approved service management.
- [pypsrp](https://github.com/jborean93/pypsrp): PowerShell remoting over WinRM.

## References

- [Microsoft - Configure Windows to automate logon](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon)
- [Microsoft - Autologon](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon)
- [Microsoft - Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)
- [Microsoft - Installation and configuration for Windows Remote Management](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management)
- [Pentest Journeys - Sauna](https://x7331.gitbook.io/boxes/boxes/easy/sauna#nxcs-reg-winlogon)
