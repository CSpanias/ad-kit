# Machine Account Quota Check

Retrieves the domain Machine Account Quota (MAQ) and tests whether an
authenticated user can create, authenticate with, and delete a machine account.

```bash
ad-kit check maq
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Probes and commands

AD-KIT reads the quota and linked policy scopes using Impacket's authenticated
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py),
then checks linked SYSVOL security templates using its
[`SMBConnection`](https://github.com/fortra/impacket/blob/master/impacket/smbconnection.py)
for an
`Authenticated Users` machine-account privilege assignment. This is not an
effective-policy calculation; the table's Linked Policy Assignment is not proof
that the assignment applies to a particular domain controller. Unreadable
policy data is reported as incomplete without hiding a successfully read quota.
Other linked templates are still inspected when an individual template cannot
be read.

If the Machine Account Quota is greater than zero, ad-kit uses Impacket to
create a test machine account under `CN=Computers` over encrypted NT LAN Manager (NTLM)/Simple Authentication and Security Layer (SASL)
Lightweight Directory Access Protocol (LDAP), authenticate as the account over Server Message Block (SMB), and delete it over LDAP. The
password is not recorded in the evidence.

## What it checks

ad-kit:

1. Reads the [`ms-DS-MachineAccountQuota`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota)
   value and checks for an `Authenticated Users` assignment in linked policies.
2. If the quota is greater than zero, attempts to create a test machine account.
3. Authenticates as the machine account, then deletes it and records the
   cleanup method.

If creation is confirmed, ad-kit attempts cleanup even if authentication fails
or is interrupted. If creation's response is lost, ad-kit warns that the account
may remain but does not delete it automatically because ownership is uncertain.
Check the named account manually.

If the Standard User cannot remove a
confirmed test account, ad-kit offers a retry with Domain Administrator
credentials. If cleanup remains unconfirmed, ad-kit warns at the end with the
account name and creation evidence path. Declining the retry also requires
manual cleanup.

The progress bar shows each attempted step; administrator cleanup is optional.
When a finding is generated, the console labels the quota, creation,
authentication, and attempted cleanup evidence without repeating state-changing
operations. Full computer-container search results and other evidence are
retained in evidence files.

The report presents protocol context and risk before sequential quota,
creation, authentication, and cleanup steps. Each attempted step includes
its captured result when available. The finding title distinguishes a non-zero
quota from confirmed machine-account creation, without attributing creation to
the quota rather than separately delegated permissions. The steps reflect
whether machine authentication succeeded, was not confirmed, or was not
attempted. An insufficient-permissions explanation is used only when the
standard-user cleanup response confirms that result; otherwise cleanup is
described as unconfirmed. Successful administrator cleanup is reported
separately.
Limitations follow the evidence as a closing note.

Screenshot evidence uses the captured, redacted output for the numbered
quota, creation, authentication, and cleanup steps rather than tables.
Soft-grey cards highlight the quota, tested account names, and successful
operation responses, while retaining failures and cleanup diagnostics. The
quota step remains unwrapped, and the commentary identifies the cleanup
account or states when cleanup was not confirmed.

## How it works

By default Active Directory allows any authenticated user to create up to ten
computer accounts. This simplifies workstation provisioning but is often
unnecessary in mature environments. A non-zero quota can permit machine-account
creation, subject to permissions and policy. This capability can be combined
with Resource-Based Constrained Delegation or other Kerberos techniques to
extend a foothold when their additional prerequisites are met.

## Why it matters

Machine-account creation is a building block for several escalation paths and
represents a deviation from least privilege when left at its default.

## Findings

| Finding ID | Title |
|------------|-------|
| MAQ-001 | Non-Zero Machine Account Quota; Machine Account Creation by Standard User when creation is confirmed |

## Tooling

- [Impacket](https://github.com/fortra/impacket): LDAP and SMB probes, including
  machine creation, authentication and cleanup.

## References

- [NetSPI: MachineAccountQuota is useful sometimes](https://www.netspi.com/blog/technical-blog/network-pentesting/machineaccountquota-is-useful-sometimes/)
- [Microsoft: default workstation joins](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain)
- [PacketLabs: the overlooked danger of Machine Account Quota](https://www.packetlabs.net/posts/the-overlooked-danger-how-ms-ds-machine-account-quota-fuels-ad-attacks/)