# Enumerate Command

Bootstrap an Active Directory (AD) assessment.

```bash
ad-kit enum
```

## What it does

1. **Discover the target domain**: Identifies the Domain Controller (DC) and domain name from a DC IP address.
2. **Validate a Standard User account**: Prompts for and validates standard user credentials.
3. **Validate a Domain Admin account**: Prompts for and validates Domain Admin credentials (required for NTDS dump).
4. **Enumerate Domain Controllers**: Discovers all DCs and saves their hostnames and IP addresses.
5. **Create user and machine account lists**: Exports domain users and computers to artefact files.
6. **Collect BloodHound data**: Runs RustHound-CE to collect AD graph data (optional).
7. **Dump NTDS**: Extracts NTDS.dit using Impacket secretsdump (optional, requires Domain Admin).

## Commands run

The following show the external commands run during enumeration. Placeholders
represent values supplied or discovered during the session; ad-kit passes
arguments directly rather than invoking a shell.

### Domain discovery, credential validation and DC enumeration

ad-kit uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
to read the selected DC's Lightweight Directory Access Protocol (LDAP) RootDSE, perform identity-verified authenticated
LDAP binds, and check privileged group membership.
It queries LDAP for DC computer accounts and resolves their hostnames using
the selected DC's Domain Name System (DNS) service. DNS or LDAP failures are reported rather than
silently excluding controllers.

If standard user authentication fails, ad-kit offers to retry the password
or continue to validate the provided privileged account. If that account
validates, ad-kit uses it for LDAP enumeration; the failed standard account is
not treated as validated. This is useful when directory policy restricts LDAP
access to privileged accounts. ad-kit does not switch to SMB to validate the
standard account. Instead, it uses the privileged LDAP session to look up the
standard account's presence and enabled state. This directory lookup does not
validate the standard account's password.

After an unsuccessful authentication, the operator can choose an alternate DC
IP address. ad-kit checks its RootDSE belongs to the same domain before
retrying the account. Each retry requires confirmation and can increase the
account lockout risk; a reported locked account is not retried. When the
standard account has already validated, a failed privileged-account validation
does not switch the DC used for enumeration.

It uses the validated standard user for subsequent LDAP operations, or the
validated privileged account if no standard user is available.

### Domain data collection

AD-KIT uses authenticated Impacket LDAP searches for user and computer
accounts. It stages the results, filters testing accounts, and writes the
user and computer lists itself.

### BloodHound collection

If selected, RustHound runs in the artefacts directory:

```bash
rusthound-ce -d <domain> -u '<username>' -p '<password>' -i <dc-ip> -c LdapOnly -z
```

If the server requires stronger LDAP authentication, ad-kit retries with
`--ldaps`:

```bash
rusthound-ce --ldaps -d <domain> -u '<username>' -p '<password>' -i <dc-ip> -c LdapOnly -z
```

### NTDS dump

If selected and privileged validation succeeds, ad-kit runs the following in
an isolated temporary directory for each attempted DC:

```bash
secretsdump.py '<domain>/<admin-username>:<password>@<dc-ip>' -debug -user-status -just-dc-ntlm -outputfile <domain>
```

### Retrieval

If Secure Copy Protocol (SCP) retrieval is selected and this run produced eligible files, ad-kit
uses `ip -j address show` to list interface addresses. It then displays an
`scp` command for the user to run locally; ad-kit does not execute it.

!!! warning "Credentials in process arguments"
    The commands above pass passwords as process arguments. They may be visible
    to other local users or process-monitoring tools while the commands run.
    Avoid entering real passwords into shell history when reproducing them.

## Behaviour and failure handling

Enumeration returns a nonzero exit status if a requested validation, collection,
or NTDS dump fails. Where possible, completed results are preserved.

Before connecting, an advisory preflight checks for local executables needed by
the selected options. Missing tools are reported with installation guidance, but
do not prevent the workflow from continuing. The impact summary describes data
collection and asks for confirmation before an NTDS dump; declining cancels
enumeration.

Credential validation checks the privileged groups used by NetExec's LDAP
`Pwn3d!` marker, including nested and primary-group membership. A match does
not necessarily mean Domain Admin membership or permission to dump NTDS.
The absence of a match does not prove an account is unprivileged; other
privileged groups and delegated rights are not assessed by this validation.

If the Domain Admin account cannot be validated but the standard user was
validated, enumeration continues using the standard account. A requested NTDS
dump is skipped, and the session records that privileged validation failed.
If standard-user validation is skipped or fails, a validated privileged account
can be used for enumeration instead. When a standard username was provided,
the session records its privileged LDAP directory lookup status separately
from whether the standard credentials were authenticated.

For an NTDS dump, ad-kit tries the supplied DC first, then other discovered
DCs if necessary. Each attempt is isolated; failed or incomplete dumps are
not used for retrieval. Authentication failures stop further attempts to
reduce account-lockout risk. The successful DC is shown in the console.
Secretsdump runs with debug logging so that early failures, including its
preliminary Server Message Block (SMB)/Remote Procedure Call (RPC) check, can be reported without retrying the dump on the
same DC. Only failure diagnostics are displayed, with the supplied password
and NT LAN Manager (NTLM) hashes redacted; raw debug output is not displayed.

User and computer exports are checked before being accepted. If collection
fails, existing files are not treated as this session's results; dependent
checks require a successful export. A computer export with no parsed hosts is
accepted as empty only after a successful LDAP search. Computer DNS hostnames
are used when available; account names are used as a fallback when a DNS name
is absent. If some accounts lack a usable hostname, usable hosts are exported,
the session records an incomplete inventory, and dependent checks remain
blocked. Malformed account names or incomplete searches do not replace the
previous files.

When prompted to generate an SCP retrieval command, select a displayed
interface address reachable from your local machine. The command uses the
current OS username and absolute artefact path, and includes only ZIP and NTDS
files created or updated by this run. If the SSH username differs (for
example, when running ad-kit with `sudo`), adjust it before running the
command. Linux's `ip` command is required to list addresses.

## Output

Artefacts are written to the `ad-kit/` directory:

| File | Description |
|------|-------------|
| `session.json` | Session metadata for subsequent checks |
| `domain.txt` | Target domain name |
| `dc-hostnames.txt` | Discovered Domain Controller hostnames |
| `dc-ips.txt` | Discovered Domain Controller IP addresses |
| `domain-users-filtered.txt` | Filtered domain user list |
| `domain-computers.txt` | Domain computer hostnames |
| `*.zip` | BloodHound collection (if enabled) |
| `*.ntds` | NTDS dump (if enabled) |

## Prerequisites

- RustHound-CE (`rusthound-ce`) must be installed (for BloodHound)
- Impacket (`secretsdump.py`) must be installed (for NTDS dump)
- Valid Standard User and Domain Admin credentials