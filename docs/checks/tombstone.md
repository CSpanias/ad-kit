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

The finding explains retained directory data before describing the
authenticated operator's method and the significance of the access.
The commentary gives the returned object count for each affected DC without
a separate report table; structured evidence retains the per-DC counts.
The commentary and screenshots use bounded captured-output samples rather than object tables,
showing object identifiers, available account names, and last-known parents.
Account names and returned counts are highlighted; descriptions are omitted
from the screenshot, while query errors remain visible. Long evidence lines
wrap within the report card. Full LDAP evidence is unchanged.

A closing note distinguishes read access from restore rights without repeating
the console's conditional account-name explanation. Remediation uses an
introduction followed by direct actions that preserve authorised recovery
and application dependencies.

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

- [Microsoft - Retrieving Deleted Objects](https://learn.microsoft.com/en-us/windows/win32/ad/retrieving-deleted-objects)
- [Microsoft: Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/)