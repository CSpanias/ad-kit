# Tombstone Check

Checks whether the Standard User can query deleted Active Directory (AD) objects.

```bash
ad-kit check tombstone
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
to authenticate and query deleted objects on each Domain Controller (DC).
Evidence records the Lightweight Directory Access Protocol (LDAP) search and returned attributes; the password used to
authenticate is not recorded.

## What it checks

The results table includes returned
[`sAMAccountName`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-samaccountname)
values when available;
some deleted objects may not have a name. When fewer names than objects are
returned, a note explains the difference. A note below each table identifies the
DC and the total number of deleted objects returned.

ad-kit retrieves objects in the Deleted Objects container with a read-only
query action. The query never restores or deletes anything.

## How it works

When objects are deleted in Active Directory, they enter a tombstone state and
remain in the Deleted Objects container until the tombstone lifetime expires.
These objects can retain directory attributes that disclose information about
the environment. Read access to the container should be limited to
administrative roles.

## Why it matters

A standard user who can read deleted objects may recover information about
former accounts, groups, and configuration that assists reconnaissance or
further attack planning.

## Findings

| Finding ID | Title |
|------------|-------|
| TOMB-001 | Deleted AD Objects Readable by Standard User |

## Tooling

- [Impacket](https://github.com/fortra/impacket): used for the read-only LDAP query.

## References

- [Microsoft: Active Directory Recycle Bin](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin-step-by-step)
- [Microsoft: Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/)