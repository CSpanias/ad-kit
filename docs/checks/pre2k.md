# Pre-Windows 2000 Check

Identifies pre-created computer accounts that permit authentication using the
legacy pre-Windows 2000 machine-account password convention.

```bash
ad-kit check pre2k
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

ad-kit uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
to query candidate accounts and validate tickets against Lightweight Directory Access Protocol (LDAP), and
[`getKerberosTGT`](https://github.com/fortra/impacket/blob/master/impacket/krb5/kerberosv5.py)
to request Ticket Granting Tickets (TGTs). It does not invoke NetExec for this check.

## What it checks

The console lists identified pre-created accounts and their individual TGT
acquisition results. A failed pre-authentication is reported separately from
other errors, which are recorded as incomplete.

ad-kit finds pre-created computer accounts and attempts to request a TGT using the default machine-account password.
For each account with a confirmed TGT, ad-kit verifies its client and server
principals, then uses the current in-memory ticket to attempt a signed Kerberos
LDAP bind to the same Domain Controller.

It verifies the authenticated identity and uses the controller hostname
associated with the target IP for the service ticket. If the session has no
matching hostname, it reads the target's LDAP RootDSE. Ticket or LDAP
validation failures are recorded as incomplete; they do not erase a successful
TGT result.

The console labels the probe and LDAP validation evidence; full output is
saved in the evidence directory. Commentary includes a bounded candidate
summary and, where available, up to five captured LDAP validation results.
Report screenshots use compact captured-output
cards rather than account tables, with a bounded candidate sample, explicit
omission counts, and highlighted account names and successful results.
LDAP validation output and failures remain visible separately. The first card
is labelled as enumeration and TGT requests.

Ticket caches are also saved to the existing NetExec-compatible
`~/.nxc/modules/pre2k/ccache` location, or under `NXC_PATH` when configured.
This preserves compatibility without requiring NetExec. Caches contain
credentials and should be protected accordingly. A cache save failure is
recorded as incomplete but does not prevent validation of the in-memory ticket.

## How it works

When a computer account is created with the "Assign this computer account as a
pre-Windows 2000 computer" option, the account password is derived
predictably: the
[`sAMAccountName`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-samaccountname)
is taken, the trailing `$` is removed, and
the first 14 characters are lowercased to form the password.

This predictable password can be used to request a Kerberos TGT, so
an attacker can authenticate as the computer account without any prior access.

## Why it matters

A pre-created computer account provides an unauthenticated route to valid
domain authentication through predictable machine-account credentials.

## Findings

| Finding ID | Title |
|------------|-------|
| PRE2K-001 | Pre-Windows 2000 Computer Account Credentials Permit Authentication |

The finding explains the legacy credential convention, the authenticated
operator's discovery and ticket requests, and the demonstrated impact.
Candidate counts include accounts whose requests failed; the report separately
counts successful TGT requests and lists only the accounts for which a TGT
was obtained. Only successful acquisition raises the finding. The report does
not infer recent logon activity or password changes from candidate
configuration. Remediation uses a direct introduction followed by action bullets.

## Tooling

- [Impacket](https://github.com/fortra/impacket): LDAP and Kerberos probes.

## References

- [TrustedSec: diving into pre-created computer accounts](https://trustedsec.com/blog/diving-into-pre-created-computer-accounts)
- [Microsoft: UserAccountControl attribute manipulation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Pentest Journeys: Pre-Created Machines](https://x7331.gitbook.io/boxes/tl-dr/active-directory/attacks/pre-created-machines)