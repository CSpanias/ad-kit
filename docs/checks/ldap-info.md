# LDAP Info Exposure Check

Reviews Lightweight Directory Access Protocol (LDAP) attributes for sensitive
information accessible to authenticated users, including account
descriptions, informational fields, and password attributes.

```bash
ad-kit check ldap-info
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
to search the domain for the four attributes in one authenticated, paged LDAP
query. The login password is not recorded.

## What it checks

ad-kit collects account attributes:

- [`description`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-description)
  on user objects.
- [`info`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-info)
  informational fields.
- [`userPassword`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-userpassword)
  and [`unixUserPassword`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-unixuserpassword)
  password attributes.

Description and info values are checked for whole credential-related terms,
such as password, secret, credential, and token. Generic service names such as
SQL and VPN are not treated as matches. These terms still require review and
can produce false positives. Returned password attributes are also reported.

The console lists affected settings, accounts and attributes in one table with
a masked value preview: the first four characters followed by `[REDACTED]`, or
just `[REDACTED]` for values of four characters or fewer. If a password
attribute result cannot be parsed, the table directs the user to the saved
evidence. The finding's affected-attribute table also uses masked previews;
saved LDAP output retains the returned values.

Screenshot evidence combines target and source context with up to five affected
attribute previews in a compact output card, rather than a table. Additional
affected attributes are counted, while the finding retains its full masked
table, without duplicating its attribute types in commentary bullets.
Account names and attribute names are highlighted; the existing value
redaction is preserved. Routine bind, filter, and search-response diagnostics
are omitted from the screenshot, while captured errors remain visible and
the saved LDAP evidence is unchanged.

The finding explains directory attribute access and its risks before describing
the operator's authenticated search. The operator's username and linked
Impacket class appear in the commentary, with limitations after the evidence
as a closing note instead of a separate Technical details section.
Remediation uses an introduction followed by action bullets. Where password
attributes are returned, it also advises reviewing their permissions and
application dependencies before changes.

## How it works

Administrators sometimes leave operational notes in the
[`description`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-description)
and [`info`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-info)
fields that include passwords, account details, or infrastructure information.
The [`userPassword`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-userpassword)
and [`unixUserPassword`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-unixuserpassword)
attributes can expose password or hash values to authenticated users depending
on the directory configuration and its access controls. `userPassword` can
also be used for password modification in supported configurations, so its
role and dependencies should be checked before modifying it. Keyword matches and returned
password-attribute values require review; they do not prove that usable
credentials were exposed.

## Why it matters

Sensitive LDAP information supports credential discovery and shortens the path
from a foothold to further access, particularly where password material is
exposed directly.

## Findings

| Finding ID | Title |
|------------|-------|
| LDAPINFO-001 | Potentially Sensitive Information in LDAP Attributes |

The single finding identifies the attributes returned by the check and
provides additional guidance when password attributes are returned.

## Tooling

- [Impacket](https://github.com/fortra/impacket): used for the LDAP search.
- [ldapsearch-ad](https://github.com/yaap7/ldapsearch-ad): LDAP enumeration.

## References

- [MITRE ATT&CK T1087: Account Discovery](https://attack.mitre.org/techniques/T1087/)
- [MITRE ATT&CK T1552.001: Credentials in Files](https://attack.mitre.org/techniques/T1552/001/)
- [Microsoft: Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/)