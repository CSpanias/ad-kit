# NoPAC Check

Checks each discovered Domain Controller (DC) for indicators of the NoPAC vulnerability chain
([`CVE-2021-42278`](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42278)
and
[`CVE-2021-42287`](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42287))
by comparing Privilege Attribute Certificate (PAC) and non-PAC Ticket
Granting Ticket (TGT) responses.

```bash
ad-kit check nopac
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated).

## Commands run

ad-kit requests two Kerberos TGTs for the Standard User against each DC using
Impacket's
[`getKerberosTGT`](https://github.com/fortra/impacket/blob/master/impacket/krb5/kerberosv5.py):
one with a PAC requested and one without. It
then compares the encoded ticket sizes in-process; no separate command is run.

## What it checks

ad-kit compares the size of a TGT returned with a PAC against one returned
without it. A "without PAC" TGT smaller than the "with PAC" TGT is reported as
a NoPAC indicator. This comparison does not establish that the complete
privilege-escalation chain is exploitable or that the user can create or
modify a suitable machine account.
The console and captured output identify whether this indicator was observed;
neither result alone confirms patch status or exploitability.

The report explains Kerberos ticket context and the attack prerequisites
before describing the operator's authenticated requests. Ticket sizes for
all affected DCs remain in the finding, followed by a closing limitations
note instead of a separate Technical details section.

Screenshot evidence shows one affected DC's captured ticket requests and
sizes in a soft-grey output card, highlighting both sizes and the assessment.
Additional affected DCs are counted without changing the full finding evidence.

## How it works

NoPAC chains two issues:

- [`CVE-2021-42278`](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42278)
  is [`sAMAccountName`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-samaccountname)
  spoofing: an account can be renamed to match a
  DC (minus the trailing `$`).
- [`CVE-2021-42287`](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42287)
  is a Key Distribution Centre (KDC) lookup flaw: requesting a service ticket for a nonexistent account
  causes the KDC to append `$` and resolve the matching machine account,
  mis-associating the ticket.

The PAC carries the user's security information: the security identifier (SID), groups, and rights. A
controller that returns a TGT without a PAC can be induced to issue tickets
that bypass normal PAC validation, enabling the `S4U2Self` flow to impersonate
a privileged user such as Administrator.

## Why it matters

A vulnerable controller can be abused to escalate a standard domain account up
to Domain Administrator. NoPAC and
[`sAMAccountName`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-samaccountname)
spoofing are independent
conditions: a controller may be NoPAC-vulnerable while still blocking the
rename (for example with
[`ms-DS-MachineAccountQuota`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-ms-ds-machineaccountquota)
set to zero). Patching is
the only complete fix.

## Findings

| Finding ID | Title |
|------------|-------|
| NOPAC-001 | NoPAC Vulnerability Indicators Identified |

## Tooling

- [Impacket](https://github.com/fortra/impacket): `getKerberosTGT` (used by this check).
- [noPac](https://github.com/cube0x0/noPac): scanner and exploitation.

## References

- [Pentest Journeys: NoPAC](https://x7331.gitbook.io/boxes/tl-dr/active-directory/attacks/nopac)
- [Fortinet: from user to Domain Admin in 60 seconds](https://www.fortinet.com/blog/threat-research/cve-2021-42278-cve-2021-42287-from-user-to-domain-admin-60-seconds)
- [MSRC: CVE-2021-42278](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42278)
- [MSRC: CVE-2021-42287](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42287)