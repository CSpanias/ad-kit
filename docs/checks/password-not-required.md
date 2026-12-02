# Password Not Required Check

Identifies enabled user accounts configured without a required password
([`PASSWD_NOTREQD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)).

```bash
ad-kit check password-not-required
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
to authenticate and search the domain naming context for the
[`PASSWD_NOTREQD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
flag. It records the Lightweight Directory Access Protocol (LDAP) filter and returned account names
as evidence without recording the password. If the authenticated identity or
search cannot be confirmed, the check is reported as incomplete.

When affected accounts are found, AD-KIT uses Impacket to check their direct,
nested, and primary-group membership in monitored privileged groups.

## What it checks

ad-kit lists accounts with the
[`PASSWD_NOTREQD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
flag set and reports enabled
accounts. Accounts with names ending in `$` are excluded as a convention
for machine and trust accounts, whose credentials are managed differently
from ordinary user passwords. The flag alone does not establish a weak or
blank machine-account password. This name-based exclusion is not a definitive
account-type check and can also omit other accounts whose names end in `$`.

When accounts are found, ad-kit queries the monitored privileged groups together
and shows direct, nested, and primary-group memberships in an additional
column and the finding evidence. Failed membership lookups are reported as
incomplete without discarding the account finding.

The finding introduces the account flag before describing the authenticated
operator's LDAP search and observed accounts. Its closing note distinguishes
configuration from demonstrated passwordless authentication and confirms that
accounts were not modified. Remediation uses an introduction followed by
direct actions, with references explaining the flag and its potential effect
on minimum password length.

Screenshot evidence shows the target, query source, flag result, and up to
five account names with available privileged-group context in a captured-output
card rather than a table. Accounts with identified privileged-group membership
appear first in both the report list and screenshot sample. Additional accounts
are counted, long lines remain unwrapped, and proof values are highlighted. Routine bind/filter/search
diagnostics are omitted; genuine errors appear in the closing note.
The full account list and saved LDAP output remain available.

## How it works

The
[`PASSWD_NOTREQD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
flag can allow a password shorter than the configured minimum, or even a blank
password, depending on how the password is set and other applicable controls.
It does not prove the current password's length or that blank-password
authentication will succeed, and it should not be treated as bypassing every
password or authentication control.

## Why it matters

Short or blank passwords can make accounts easier to compromise where they are
permitted. Reviewing flagged accounts confirms whether the setting is still
required.

## Findings

| Finding ID | Title |
|------------|-------|
| PASS-002 | Accounts Configured Without a Required Password |

## Tooling

- [Impacket](https://github.com/fortra/impacket): used for account and privileged-group searches.

## References

- [ldapwiki: PASSWD_NOTREQD](https://ldapwiki.com/wiki/Wiki.jsp?page=PASSWD_NOTREQD)
- [Microsoft: UserAccountControl attribute manipulation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Specops: find accounts using password not required](https://specopssoft.com/blog/find-ad-accounts-using-password-not-required-blank-password/)