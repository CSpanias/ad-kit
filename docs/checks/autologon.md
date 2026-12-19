# AutoLogon

```bash
ad-kit check autologon
```

The check assesses discovered domain computers and Domain Controllers for a
nonempty `DefaultPassword` in
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`.
It also runs in the full assessment; use `--exclude autologon` to omit it.
Without computer inventory, only known Domain Controllers are assessed.

For each host, the check attempts:

1. Standard User registry access through SMB/Remote Registry RPC.
2. Standard User local registry access through PowerShell over WinRM.
3. Supplied Domain Administrator credentials over SMB, then WinRM, only if
   the Standard User routes could not complete.

A completed query without a stored password stops the fallback chain.
If only Domain Administrator credentials were supplied, the privileged stage
can run independently.

When RemoteRegistry is stopped or disabled, a separate prompt asks permission
to enable/start it using the account for that stage, defaulting to no.
Standard User and Domain Administrator attempts require independent approval.
The original service state and startup configuration must be readable before
any changes are made. The check attempts to restore both afterward and prints
cleanup failures requiring manual action. Queries and prompts run sequentially.
The service approval question is printed on its own line before input begins,
so it remains visible while the assessment progress display is active.

WinRM attempts HTTPS on port 5986 with certificate validation, then HTTP on
port 5985 with NTLM message encryption.
HTTPS uses the target hostname, which must resolve locally and match a trusted
certificate; HTTP uses the address resolved through the assessment DC.
Transport timeouts are bounded; service-state transitions are limited to
15 seconds and PowerShell execution has a 30-second polling deadline.
WinRM requires remote PowerShell access but not RemoteRegistry.
The registry query is read-only and does not change AutoLogon configuration.

`AUTOLOGON-001` demonstrates Standard User access to a nonempty password.
`AUTOLOGON-002` identifies plaintext storage found using the privileged fallback,
without claiming Standard User exposure. A stored password is reported even
when AutoLogon is disabled. Password values are never included in console
output, evidence, or reports, and are not tested or reused.
Successful queries explicitly print the password-presence status and AutoLogon
enabled status separately. A disabled AutoLogon setting does not imply that
the password value is absent.

`AUTOLOGON-003` is a separate service-permission finding, created only when
Standard User credentials actually enable RemoteRegistry (confirmed by
querying its startup configuration) or start it (confirmed by querying its
running state). Approval, denied attempts, and DA service changes alone do not
create this finding. It remains reportable even if the subsequent registry
query fails or finds no password, and does not claim credential exposure.

Unsuccessful routes appear only as console diagnostics. If all routes fail,
no credential finding or coverage gap is recorded, and the result is not labelled clean.
Any independently confirmed Standard User service-control finding is retained.
This is a limited Winlogon storage check: it does not extract LSA secrets used
by Sysinternals AutoLogon, so an absent registry password is not proof that
AutoLogon credentials are absent in every storage mechanism.
