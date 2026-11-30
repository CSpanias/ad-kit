# Password Never Expires Check

Identifies enabled user accounts configured with a non-expiring password
([`DONT_EXPIRE_PASSWD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)).

```bash
ad-kit check password-never-expires
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
to authenticate and search the domain naming context for the
[`DONT_EXPIRE_PASSWD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
flag. It records the Lightweight Directory Access Protocol (LDAP) filter and returned account
names as evidence without recording the password. If the authenticated identity
or search cannot be confirmed, the check is reported as incomplete.
Screenshot evidence shows at most five account rows, including a count of
omitted accounts when needed. The saved evidence retains the full list.

When affected accounts are found, AD-KIT uses Impacket to check their direct,
nested, and primary-group membership in monitored privileged groups.

## What it checks

ad-kit lists accounts with the
[`DONT_EXPIRE_PASSWD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
flag set and reports enabled
user accounts. Machine accounts (names ending in `$`) are excluded because their
secrets rotate independently of this flag. Disabled accounts are excluded.
Failed or incomplete searches are reported as incomplete rather than as an
empty result.

When accounts are found, ad-kit queries the monitored privileged groups together
and shows direct, nested, and primary-group memberships in an additional
column and the finding evidence. Failed membership lookups are reported as
incomplete without discarding the account finding.
The commentary table lists privileged accounts first, followed by other
accounts up to ten rows. If there are more than ten privileged accounts, all
are shown. A note reports omitted accounts. If membership lookup fails, all
accounts remain visible with unknown membership.

## How it works

The
[`DONT_EXPIRE_PASSWD`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
flag exempts an account's password from password-expiration policy. It does not
by itself mean the password is weak or compromised, but a password that never
expires remains valid for longer, increasing its exposure window if it is
disclosed. Service accounts may legitimately need the setting, but should use
managed credentials where practical.

## Why it matters

A non-expiring password that is disclosed or guessed remains usable
indefinitely. Reviewing these accounts confirms whether the setting is
justified.

## Findings

| Finding ID | Title |
|------------|-------|
| PASS-003 | Accounts Configured with Non-Expiring Passwords |

## Tooling

- [Impacket](https://github.com/fortra/impacket): used for account and privileged-group searches.

## References

- [ldapwiki: DONT_EXPIRE_PASSWORD](https://ldapwiki.com/wiki/Wiki.jsp?page=DONT_EXPIRE_PASSWORD)
- [Microsoft: UserAccountControl attribute manipulation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)
- [Microsoft: Group Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)