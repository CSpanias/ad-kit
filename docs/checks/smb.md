# SMB Check

Evaluates Server Message Block (SMB) signing, SMB version 1 (SMBv1), anonymous access, and Standard User read and
write-related access to shares across discovered systems.

```bash
ad-kit check smb
```

!!! info "Prerequisite"
    Requires the Domain Controller (DC) and domain computer inventories from
    `ad-kit enum`. The share-access checks use a Standard User account.

## Probes

ad-kit uses Impacket's
[`SMBConnection`](https://github.com/fortra/impacket/blob/master/impacket/smbconnection.py)
to negotiate SMB and test an empty-credential session, and its
[`SRVS`](https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/srvs.py)
Remote Procedure Call (RPC) implementation to enumerate shares. On DCs, it also uses
[`SAMR`](https://github.com/fortra/impacket/blob/master/impacket/dcerpc/v5/samr.py)
RPC to enumerate account names. Share and user enumeration are independent and
reuse the same empty-credential session, which may be anonymous, Guest-mapped,
or of unverified identity.

Names are resolved using the specified DC's Domain Name System (DNS) service. Computer accounts
with confirmed missing A and AAAA records are skipped and counted in a console
notice. DNS timeouts and other lookup errors are not treated as missing
records. The account inventory remains unchanged.

SMBv1 is probed separately. An explicit rejection or a connection reset during
the SMBv1-only probe is treated as disabled, consistent with the relevant
NetExec behavior. A reset is not definitive proof: filtering or a transient
network problem may also cause it. Other failures, including timeouts, remain
unknown. The raw reset is retained in the per-host evidence.

The share-access checks use the Standard User account and are prompted only
when needed. SMB configuration is checked on DCs first, and their results are
displayed before the remaining hosts are checked. Each batch and the
subsequent share-access checks use up to four workers by default; use
`--workers` to choose between 1 and 16.

Share access is checked once per host. The console groups shares by host and
reported permissions, omitting read-only `IPC$` and `print$` entries. Writable
entries for these shares remain visible. Probe evidence remains in the
evidence directory, and the omission does not affect findings.

## What it checks

ad-kit records:

- **SMB signing** - required or not.
- **SMBv1** - enabled or not.
- **Empty-credential enumeration** - whether share or user enumeration was
  verified after an empty-credential SMB login, including sessions whose
  identity could not be verified.
- **Anonymous enumeration** - share counts on all hosts and account counts
  on DCs, when enumeration succeeds.
- **Share access** - readable and write-related share permissions reported for
  the Standard User by listing directories and opening existing share roots
  with write-related access masks, without creating or changing files. Only
  write-related permissions generate a finding. Its commentary also explains
  the potential exposure from excessive read access without claiming sensitive
  content was discovered. Its evidence table groups
  shares by host and reported permissions; write-related permissions alone do
  not prove direct file-write access.

- **WRITE**: The share root accepted a generic write or add-file access
  request, suggesting the user may be able to create files directly there.
- **WRITE (ACL)**: The share root accepted a request to change its
  discretionary access control list or ownership. This may allow the user to
  grant themselves write access first, but direct file-write access was not
  confirmed.
- **WRITE (SUBDIR)**: The share root accepted a request to add a subdirectory.

These are access checks, not attempts to change permissions or create files.
Effective access may also depend on filesystem permissions and server-side
controls.

The signing, SMBv1, and anonymous checks are unauthenticated. The
share-access checks use the Standard User account and are prompted only when
needed.

The host configuration table summarises signing, SMBv1, and anonymous
enumeration counts in one row each. Unknown counts include hosts without
usable configuration results.

The DC table reports anonymous enumeration as **Permitted** when share names
or users are observed, including through Guest-mapped sessions. It reports
**Disabled** for confirmed denial or completed empty results, and **Unknown**
for incomplete results. The host summary uses the same distinction.

An explicit share-access denial and a successful user check with no returned
users do not create coverage gaps. Other incomplete checks remain recorded
separately. User enumeration is attempted only on DCs. The DC table includes
share and user count columns only when the corresponding objects are observed
on at least one DC.

This status describes enumeration results, not whether a null session was
established. If SMB accepts empty credentials without identifying the session
as null or Guest, ad-kit tries SMBv1 when available, and otherwise tests the
accepted session without claiming a particular identity.

The SMB signing and SMBv1 findings list affected systems together, tagging
DCs. Per-host probe evidence remains in the evidence directory. Incomplete
checks are also recorded in the HTML report.

All four findings use compact captured-output excerpts for screenshot evidence,
with a soft-gray card and highlighted observations rather than a table. Signing
and SMBv1 samples highlight the relevant negotiation result. Enumeration samples
highlight returned names, retain session identity and partial errors, and bound
each list with an explicit omission count. Share-access evidence identifies the
operator account and highlights write-related permissions, sampling one DC and
one other host where available. Additional sampled-out hosts are counted, while
the finding retains its complete affected-asset list.

Method context and linked Impacket class names appear in the finding commentary
alongside the bounded probe summaries, rather than a separate Technical details
section. Each narrative explains the
protocol or access model and its risks before the operator's method and results.
Performed actions are described in the past tense. Limitations and incomplete
coverage notes follow the affected-asset evidence. A successful negotiation or
write-related permission check is not presented as proof of exploitation or
effective file-write access.

Enumeration counts reflect names returned by RPC, not whether shares are
readable. Partially returned share and account counts are marked as
incomplete.

The anonymous-enumeration finding describes share names, user account names,
or both according to the objects actually observed across hosts. It notes
that enumeration does not prove access to share contents when share names
were observed. A denied or incomplete share probe does not invalidate
separately observed account enumeration. Its commentary lists observed user
and share counts per affected asset; identical complete user counts are stated
once, while partial counts are marked incomplete. Counts are not combined into
a deduplicated domain-wide total. Session identity details, when verified,
remain in the probe evidence.
Its screenshot evidence omits explicitly denied enumeration probes. Full
per-host probe evidence remains in the evidence directory.

Share-access results reached through different target names are consolidated
only when SMB returns the same non-zero server GUID and DNS hostname.
Identical share names and permission sets are then shown once under the
server-reported hostname. Different permissions remain separate. DNS addresses,
domain names, and share names alone are not used to infer duplicate servers.
SMBv1 targets and connections without a confirmed identity remain separate.
The writable-share evidence retains the tested aliases and all original
per-target probe files; screenshot host counts reflect consolidated servers.

For confirmed anonymous-enumeration findings, the console displays one
current-run sample showing the actual probe and observed names, limited to 10
per list. It prefers a DC and falls back to another host with share names.
Evidence for other hosts remains in the evidence directory.

If a host or an individual enumeration probe fails, ad-kit retains confirmed
results from other checks and hosts. The console summarises affected host
counts beside the relevant configuration or share-access results; individual
incomplete checks are listed in the HTML report.

DCs without usable SMB configuration results are omitted from the DC table.
Their absence does not establish whether they are offline, filtered, or
otherwise unreachable. The share-access checks still attempt every eligible
host, excluding computer accounts with confirmed missing DNS address records.

## How it works

SMB is the Windows file-sharing and remote-administration protocol, reachable
on ports 139 and 445. SMB signing adds a keyed hash to each SMB message,
derived from a session key established during authentication. Each side uses
this hash to confirm that a message came from a peer holding the same key and
was not modified in transit.

Because NT LAN Manager (NTLM) provides no mutual authentication, an attacker positioned between
a client and a server can forward the authentication exchange (relay). If the
target does not require SMB signing, the relayed session can be used. If
signing is required, the attacker cannot produce valid signatures without the
session key, so the relayed session cannot be used.

SMBv1 is the legacy version of the protocol and lacks the protections of SMB version 2 (SMBv2)
and SMB version 3 (SMBv3). It has been tied to several long-standing vulnerabilities and
should be disabled.

## Why it matters

- Without signing, SMB authentication can be relayed and messages can be
  modified.
- With SMBv1 enabled, hosts expose legacy functionality with known weaknesses.
- With anonymous access, share names and account lists can be enumerated
  without credentials.
- Where effective file-write access is available, unintended file placement or
  modification may enable NTLM authentication capture and relay attacks.

## Findings

| Finding ID | Title |
|------------|-------|
| SMB-001 | SMB Signing Not Enforced |
| SMB-002 | SMBv1 Enabled |
| SMB-003 | SMB Enumeration Permitted with Empty Credentials |
| SMB-004 | Write-Related SMB Share Permissions Granted to Standard User |

## Tooling

- [Impacket](https://github.com/fortra/impacket): used for SMB and RPC probes.
- [smbmap](https://github.com/ShawnDEvans/smbmap): share enumeration and access.
- [smbclient](https://www.samba.org/): SMB client for share interaction.
- [enum4linux-ng](https://github.com/cddmp/enum4linux-ng): enumeration.

## References

- [mollysec: SMB Signing and NTLM Relay Explained](https://mollysec.com/posts/smb-signing-and-ntlm-relay-explained/)
- [Microsoft: SMB signing overview](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
- [Microsoft: detect, enable, and disable SMBv1](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3)
- [Pentest Journeys: SMB](https://x7331.gitbook.io/boxes/services/tcp/shares/smb-139-445)
- [Pentest Journeys: NTLM relay](https://x7331.gitbook.io/boxes/tl-dr/active-directory/attacks/ntlm-relay)