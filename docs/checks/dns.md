# DNS Check

Checks whether authenticated users can create records within Active
Directory (AD)-integrated Domain Name System (DNS) zones (ADIDNS).

```bash
ad-kit check dns
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated) and
    [bloodyAD](https://github.com/CravateRouge/bloodyAD) installed.

## Commands run

ad-kit uses bloodyAD to add and remove a temporary
[`dnsRecord`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-dnsrecord):

```bash
bloodyAD -u <username> -p <password> -d <domain> --dc-ip <dc_ip> add dnsRecord <name> <ip>
bloodyAD -u <username> -p <password> -d <domain> --dc-ip <dc_ip> remove dnsRecord <name> <ip>
```

The [`add dnsRecord`](https://github.com/CravateRouge/bloodyAD/wiki/User-Guide#add-dnsrecord) and [`remove dnsRecord`](https://github.com/CravateRouge/bloodyAD/wiki/User-Guide#remove-dnsrecord) commands come from the bloodyAD User Guide.

## What it checks

ad-kit verifies whether a standard domain user can modify DNS data by adding a
temporary
[`dnsRecord`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-dnsrecord)
entry, checking the exact node and A value using an
authenticated Lightweight Directory Access Protocol (LDAP) base search with Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
in the default domain DNS partition, and
attempting to remove it. This confirms the directory record, not DNS
resolution.

A failed or inconclusive confirmation is marked incomplete and does not
prevent cleanup or invalidate a confirmed creation. If removal cannot be
confirmed, it warns with the record name and creation evidence path. It may
prompt for Domain Administrator credentials to retry cleanup; otherwise, check
whether the record remains and remove it.

When a finding is generated, the console shows the redacted commands and
output under numbered creation, confirmation, and cleanup headings, without
repeating state-changing commands.
The console shows the decoded A values; the LDAP response is retained in the
evidence directory. The finding describes the authenticated operator,
linked tooling, and validation method in its commentary rather than a
separate Technical details section. It also shows the captured creation result
and, when available, the LDAP confirmation summary as in-text excerpts.
Limitations follow the recorded outcomes
as a closing note, distinguishing record creation from existing-record
modification and directory confirmation from DNS resolution.

Screenshot evidence retains the redacted commands and captured responses in
soft-grey output cards rather than tables. Creation, confirmation, and cleanup
proof is highlighted, including administrator cleanup when attempted. The
creation command remains unwrapped.

## How it works

Active Directory-integrated DNS zones are stored in the AD database and
replicated between Domain Controllers. In a secure configuration, only
authorised principals can create or modify records. If an authenticated user
can add arbitrary records, they can register names that redirect traffic,
impersonate a service, or support further attacks.

## Why it matters

DNS names are widely trusted by domain systems, so the ability to create or
modify records can be leveraged for traffic redirection, spoofed services such
as Web Proxy Auto-Discovery (WPAD), or availability disruption.

## Findings

| Finding ID | Title |
|------------|-------|
| DNS-001 | Standard User Can Create DNS Records |

## Tooling

- [bloodyAD](https://github.com/CravateRouge/bloodyAD): used by this check.
- [krbrelayx](https://github.com/dirkjanm/krbrelayx): `dnstool.py` for ADIDNS records.
- [dnsrecon](https://github.com/darkoperator/dnsrecon): DNS enumeration.

## References

- [Microsoft: configure DNS dynamic updates](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-dns-dynamic-updates-windows-server-2003)
- [Microsoft: DNS and Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/dns-and-ad-ds)
- [Netwrix: DNS in Active Directory](https://blog.netwrix.com/2017/02/17/dns-in-active-directory/)
- [Pentest Journeys: DNS](https://x7331.gitbook.io/boxes/services/tcp/dns-53)
- [Pentest Journeys: DnsAdmins](https://x7331.gitbook.io/boxes/tl-dr/active-directory/groups/dnsadmins)