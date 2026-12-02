# Authentication Coercion Check

Identifies Domain Controllers (DCs) that expose authentication-coercion
techniques.

```bash
ad-kit check coercion
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated) and the DC
    hostname inventory and selected DC IP from `ad-kit enum`.

## Commands run

ad-kit runs one NetExec module against the DC host list
(`dc-hostnames.txt`):

```bash
nxc smb <targets> -u <username> -p <password> --dns-server <dc_ip> -M coerce_plus
```

For interactive multi-host scans, ad-kit displays NetExec's progress when
available; otherwise, it keeps the activity spinner.

## What it checks

ad-kit reports which coercion-related Remote Procedure Call (RPC) interfaces are reachable
(including PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, and MSEven). PrinterBug is
reported only when `coerce_plus` confirms it, so a separate Print Spooler
check is not run. For each technique, `coerce_plus` connects to the relevant
RPC endpoint and binds to its interface using the Standard User's
credentials; it does not send a coercion request or trigger outbound
authentication, so a result confirms reachability, not an observed callback.

The finding lists affected DCs and the reachable coercion interfaces for each
host. When matching output is available, the commentary shows the redacted
command and a sample of NetExec's captured output. Its `VULNERABLE` label
indicates interface reachability, not a demonstrated coercion callback.
A screenshot shows the redacted
command and a derived RPC-bind summary for one DC, with a count of any
additional affected hosts. Technique names and reachability results are
highlighted, and long evidence lines remain unwrapped. The screenshot does
not repeat NetExec's `VULNERABLE` label,
which could otherwise imply a demonstrated coercion callback.
Full evidence remains available on disk.

The finding explains coercion, the authenticated operator's method and
observations, and the conditional relay impact. A closing note distinguishes
reachable interfaces from a demonstrated callback or relay, without a separate
Technical details section. Remediation retains its introduction and uses
direct action bullets.

## How it works

Authentication coercion abuses legitimate Windows services and RPC interfaces
to make a DC authenticate back to a host controlled by the
attacker. Common techniques include PrinterBug (via the Print Spooler
service), PetitPotam (via MS-EFSR), DFSCoerce (via MS-DFSNM), and MSEven.

Coercion by itself does not compromise the controller. Its value is the
outbound NT LAN Manager (NTLM) authentication it produces, which can then be relayed to a
service that accepts relayed authentication, such as a host without Server Message Block (SMB) signing
or an Active Directory Certificate Services web enrolment endpoint.

## Why it matters

A coercible DC is a source of authentication that can be turned into
impersonation of its machine account through NTLM relay. When combined with a
suitable relay target, this can lead to privilege escalation; for example,
relaying a DC machine account to an unsecured Active Directory Certificate Services (AD CS) endpoint can lead to
domain compromise. Microsoft recommends disabling the Print Spooler service
on DCs.

## Findings

| Finding ID | Title |
|------------|-------|
| COERCE-001 | Authentication Coercion Interfaces Reachable on Domain Controllers |

## Tooling

- [NetExec](https://github.com/Pennyw0rth/NetExec): used by this check.
- [Coercer](https://github.com/p0dalirius/Coercer): coercion enumeration.
- [PetitPotam](https://github.com/topotam/PetitPotam): MS-EFSR coercion.
- [Responder](https://github.com/lgandx/Responder): name resolution poisoning.
- [Impacket](https://github.com/fortra/impacket): `ntlmrelayx`.

## References

- [mollysec: LLMNR/NBT-NS Poisoning Explained](https://mollysec.com/posts/llmr-nbt-ns-poisoning-explained/)
- [mollysec: SMB Signing and NTLM Relay Explained](https://mollysec.com/posts/smb-signing-and-ntlm-relay-explained/)
- [Pentest Journeys: NTLM Relay](https://x7331.gitbook.io/boxes/tl-dr/active-directory/attacks/ntlm-relay)
- [MITRE ATT&CK T1187: Forced Authentication](https://attack.mitre.org/techniques/T1187/)
- [Microsoft: NTLM overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/ntlm-overview)
- [Microsoft: print spooler service security guidance](https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server)