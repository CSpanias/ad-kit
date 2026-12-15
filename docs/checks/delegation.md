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
direct, nested, and primary-group memberships together.

The results table lists affected accounts alongside each delegation count.
For RBCD it lists each reported delegating principal and resource as
`principal -> resource`. The count is the number of distinct relationships.

Reported relationships require security descriptor review; they do not by
themselves prove effective permissions or an exploitable condition.
Enumeration excludes disabled accounts; unresolved principals are reported as
incomplete.

Each finding explains the delegation mechanism, identifies the authenticated
operator and Impacket LDAP method, and describes the observed account or
relationship count before discussing conditional impact. A closing note
distinguishes configuration from demonstrated impersonation and retains
captured enumeration errors. Remediation uses a direct introduction followed
by action bullets, with descriptively labelled references.

The commentary lists affected accounts or relationships and, where available,
delegation targets. It does not repeat sampled LDAP output in a code block.

Screenshot evidence uses compact captured-output cards rather than tables,
showing up to five accounts or principal-to-resource references. Relevant
delegation types, privileged groups, and captured account flags or target
services provide context, while RBCD cards identify descriptor references
without claiming effective permissions. Proof values are highlighted, long
lines remain unwrapped, and additional results are counted. The full structured
evidence and raw LDAP output are preserved; routine filters, bind responses,
binary descriptors, and query diagnostics do not clutter the screenshot.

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
and wider compromise. Where delegation is required, constrain it to necessary
services and separate it from administrative privileges. RBCD can provide
resource-side control but still requires careful permissions review; managed
service accounts improve credential rotation rather than eliminating delegation
risk.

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