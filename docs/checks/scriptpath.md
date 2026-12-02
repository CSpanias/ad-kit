# Script Path Check

Enumerates user logon script paths and checks whether the Standard User has
write access to those scripts.

```bash
ad-kit check scriptPath
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

AD-KIT reads user logon script paths with an authenticated Impacket
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
search and records the search and results as evidence without the login password.

The resolved Server Message Block (SMB) paths are then inspected using write-capable file handles
(Impacket's
[`SMBConnection`](https://github.com/fortra/impacket/blob/master/impacket/smbconnection.py),
in-process - no separate shell command).
If an access control list (ACL) query fails, ad-kit records the incomplete check and still attempts
the write-access probe where possible.
Explicit DC hostnames in paths are resolved using the selected DC's DNS server;
failed lookups leave the affected path incomplete.
The console shows access status and adds a Notes column when there are errors;
detailed ACL entries are
preserved in `ad-kit/evidence/scriptpath-permissions.txt`.
Batch progress reports the finding count and identifier, consistent with other
checks; per-path access results remain in the detailed console table and saved
evidence. An LDAP scriptPath attribute alone does not establish that the
referenced file exists.
A missing file on the queried share leaves its write access unknown.

The finding explains logon scripts, the authenticated LDAP and SMB method,
the number of writable assignments, and the conditional execution impact.
A closing note confirms that no files
or permissions were changed and distinguishes granted access from demonstrated
script execution or privilege escalation. Remediation uses a direct
introduction followed by actions covering file, directory, and share permissions.

Screenshot evidence presents one writable assignment as a captured-output
card, with the assigned account, resolved script path, and granted write
or append access. Paths and access results are highlighted, long lines remain
unwrapped, and additional writable assignments are counted. Full ACL entries
remain in saved permission evidence rather than cluttering the screenshot;
inspection errors are retained in closing notes and incomplete-check results.

## What it checks

ad-kit:

1. Reads the
   [`scriptPath`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-scriptpath)
   attribute from user objects.
2. Resolves each path (relative paths are resolved against the NETLOGON share).
3. Inspects the resolved SMB paths using write-capable file handles, without
   writing any data.

## How it works

A logon script runs automatically when the associated user signs in. Scripts
are normally stored under the `SYSVOL` tree and exposed through the NETLOGON
share. If a lower-privileged user can write to a script that a higher-privileged
or targeted account runs, they can modify it to execute their own commands in
that user's context at next logon.

## Why it matters

Write access to a logon script is an opportunity to run code as the user who
executes it, which can be a step towards privilege escalation where that user
is privileged.

## Findings

| Finding ID | Title |
|------------|-------|
| SCRIPT-001 | Logon Script Writable by Standard User |

## Tooling

- [Impacket](https://github.com/fortra/impacket): Lightweight Directory Access Protocol (LDAP) search and Server Message Block (SMB) inspection.

## References

- [Microsoft: scriptPath attribute](https://learn.microsoft.com/en-us/windows/win32/adschema/a-scriptpath)
- [Microsoft: access control lists](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control-lists)
- [OffSec Blog: identifying dangerous logon scripts](https://offsec.blog/hidden-menace-how-to-identify-misconfigured-and-dangerous-logon-scripts/)
- [Semperis: GPO logon script security](https://www.semperis.com/blog/gpo-logon-script-security/)
- [Pentest Journeys: Logon Scripts](https://x7331.gitbook.io/boxes/tl-dr/active-directory/attacks/logon-scripts)