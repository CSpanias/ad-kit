# Delegation Check

Reviews Active Directory Kerberos delegation configuration and flags accounts
configured with unconstrained delegation or constrained delegation with
protocol transition, including any that are privileged. It also reports
resource-based constrained delegation (RBCD) relationships for review.

```bash
ad-kit check delegation
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and evidence

AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
for authenticated searches of delegation attributes.
Resource-based delegation security descriptors are read and their trustee security identifiers (SIDs)
are resolved in batches. Failed or unresolved trustee lookups are recorded as
incomplete.

## What it checks

ad-kit finds enabled accounts configured with unconstrained delegation and
accounts with constrained delegation and protocol transition. Disabled
accounts are not included. It excludes Domain Controller machine accounts and
the Azure AD Kerberos trust object, then flags delegated accounts that are
also members of a monitored privileged group. AD-KIT uses Impacket to search
direct and primary-group memberships together; it does not expand nested
group membership.

The results table lists affected accounts alongside each delegation count.
For RBCD it lists each reported delegating principal and resource as
`principal -> resource`. The count is the number of distinct relationships.

Reported relationships require security descriptor review; they do not by
themselves prove effective permissions or an exploitable condition.
Enumeration excludes disabled accounts; unresolved principals are reported as
incomplete. Finding screenshots show the captured LDAP evidence without a
separate summary-table screenshot. Technical details identify the LDAP
implementation and, where captured, a returned object as an example.

## How it works

Kerberos delegation lets a service request tickets on behalf of a user:

- **Unconstrained delegation** is the legacy mechanism. When a user
  authenticates to the delegated service, their Ticket Granting Ticket (TGT)
  is cached on the host and can be reused to request further tickets for that
  user. If the host is compromised, those cached TGTs can be extracted.
- **Constrained delegation** limits which services the account can impersonate
  users to. **Protocol transition** (`S4U2Self`) lets the account first obtain
  a ticket for a user who has not yet authenticated to it, and then request
  services on their behalf.

## Why it matters

Compromising a delegated account or its host can allow impersonation of the
users who authenticate to it. Where a privileged user, or the delegated
account itself, is privileged, this provides a path to privilege escalation
and wider compromise. The preferred alternative is Resource-Based Constrained
Delegation, or migrating to Group Managed Service Accounts.

## Findings

| Finding ID | Title |
|------------|-------|
| DELEG-001 | Unconstrained Delegation Enabled |
| DELEG-002 | Kerberos Constrained Delegation with Protocol Transition Enabled |
| DELEG-003 | Delegation Configured on Privileged Accounts |
| DELEG-004 | Resource-Based Constrained Delegation Configured |

## Tooling

- [Impacket](https://github.com/fortra/impacket): Lightweight Directory Access Protocol (LDAP) and Kerberos tooling.
- [krbrelayx](https://github.com/dirkjanm/krbrelayx): delegation abuse.

## References

- [Microsoft: Kerberos constrained delegation overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft: Kerberos authentication overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview)
- [Microsoft: service accounts governance](https://learn.microsoft.com/en-us/entra/architecture/service-accounts-govern-on-premises)
- [Dirk-jan Mollema: unconstrained delegation abuse](https://dirkjanm.io/krbrelayx-unconstrained-delegation-abuse-toolkit/)
- [James Forshaw: exploiting RBCD](https://www.tiraniddo.dev/2022/05/exploiting-rbcd-using-normal-user.html)