# Local Administrator Check

Determines whether the configured Standard User has local administrator access
on any domain-joined systems, including Domain Controllers (DCs).

```bash
ad-kit check local-admin
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Commands run

ad-kit uses the computer inventory created by `ad-kit enum`. If the inventory
file is missing, it falls back to an authenticated Lightweight Directory Access Protocol (LDAP) search for computer
accounts with Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py).

Computer accounts with confirmed missing A and AAAA records are skipped and
counted in the console. Other Domain Name System (DNS) failures remain incomplete; they are not
treated as proof that records are missing. The account inventory is unchanged.

Then, for each host, ad-kit authenticates over Server Message Block (SMB) with the Standard User using
Impacket's
[`SMBConnection`](https://github.com/fortra/impacket/blob/master/impacket/smbconnection.py)
and connects to the `ADMIN$` share. Successful access is treated as an
indicator of local administrator rights; no files are created. Because share
access control lists (ACLs) and remote-access restrictions can vary, neither access nor its absence is
absolute proof.
The member-system finding's note explains this limitation and confirms that
no files were created or modified and no administrative functionality was exercised.

A denied `ADMIN$` connection means the account is not treated
as a local administrator on that host and is not recorded as a coverage gap. A
login failure, a Guest-mapped session, or another failed connection is
recorded as incomplete rather than asserted as a definitive result.

Host checks run in parallel, bounded by ad-kit's `--workers` setting. The
results table lists affected hosts and DCs.

## What it checks

ad-kit authenticates with the Standard User over SMB against each host and
detects success by connecting to the `ADMIN$` share. Results are split into
member systems and DCs.

## How it works

Local administrator access grants control of a system: installing software,
modifying services, reading sensitive local data, and interacting with other
sessions. An account with local admin on one host can be used to harvest
credentials and move further through the environment. Administrative access to
a DC is far more significant because it provides direct access to Active
Directory data.

## Why it matters

Over-provisioned local administration is a common enabler of privilege
escalation and lateral movement. Restricting it to dedicated administrative
accounts reduces the impact of a compromised Standard User.

## Findings

| Finding ID | Title |
|------------|-------|
| LA-001 | Indicated Standard User Local Administrator Access |
| LA-002 | Indicated Standard User Administrative Access to Domain Controller |

## Tooling

- [Impacket](https://github.com/fortra/impacket): used by this check.

## References

- [Microsoft: local accounts](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts)
- [Microsoft: privileged access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)
- [Microsoft: securing Domain Controllers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/securing-domain-controllers-against-attack)
- [MITRE ATT&CK TA0004: Privilege Escalation](https://attack.mitre.org/tactics/TA0004/)