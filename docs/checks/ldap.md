# LDAP Check

Evaluates Lightweight Directory Access Protocol (LDAP) signing, LDAP channel
binding, and anonymous user enumeration across every discovered Domain
Controller (DC).

```bash
ad-kit check ldap
```

!!! info "Prerequisite"
    Requires the DC hostname inventory and selected DC IP from `ad-kit enum`.
    The check itself is unauthenticated.

## Probes and evidence

For each DC, AD-KIT uses Impacket's
[`LDAPConnection`](https://github.com/fortra/impacket/blob/master/impacket/ldap/ldap.py)
directly:

- It attempts an unsigned NT LAN Manager (NTLM)/Simple Authentication and Security Layer (SASL) LDAP bind with an empty username and password.
- It tests LDAP over TLS (LDAPS) channel binding with a randomly generated test identity and
  password. It compares responses to missing and invalid channel binding tokens;
  these probes may generate failed-logon events.
- It performs a paged LDAP user search after an empty-credential NTLM/SASL bind.

DC hostnames are resolved using the selected DC as the DNS server. Failed
lookups are reported as incomplete for the affected controller without
preventing checks of other controllers.

LDAP-002 presents a comparison table with one row per affected DC, showing the
responses to binds without and with an invalid channel binding token and the
inferred result. Verbose probe responses and generated test identities remain
in the saved evidence. Signing evidence uses a compact captured-output excerpt;
anonymous-enumeration evidence presents returned accounts in a table. Proof
highlights distinguish successful unsigned binds and returned accounts.

For LDAP-003, the user listing shows up to five rows; if there are more, it
shows four users and a count of the remainder. The findings and saved evidence
retain the full results. The commentary includes method context and links to
Impacket alongside the relevant probe summary or comparison table, rather than
using a separate Technical details section. Narratives explain context and
risk before the operator's method and observed results. Signing and
channel-binding limitations follow their probe results as a closing note. The
anonymous finding states that returned accounts confirm
enumeration beyond bind acceptance, without a separate routine note; captured
probe errors remain visible when present.

Anonymous enumeration is marked as permitted only when the search returns
user entries. A successful zero-result search or an explicit search rejection
requiring a successful bind is reported as disabled, without a coverage gap.
An inconclusive bind or search is reported as unknown and recorded as
incomplete. Transport Layer Security (TLS) failures and unrecognized channel-binding responses are also
reported as unknown. Channel-binding results are inferred from server
responses; unusual server behavior can make a result inconclusive.

DCs are checked concurrently, with four workers by default; use `--workers` to
choose between 1 and 16. The console shows one current-run confirmed anonymous
user search with a sample including the target, bind method, search filter,
and up to 10 user entries.

Full per-DC probe responses and returned usernames are saved in the evidence
directory. Evidence describes the operations actually performed, not a
command.

## What it checks

ad-kit records:

- **LDAP signing** - whether the controller requires signed LDAP traffic.
- **Channel binding** - whether LDAPS authentication is bound to the TLS
  session.
- **Anonymous user enumeration** - whether unauthenticated user enumeration
  was confirmed.

## How it works

LDAP is the protocol Windows systems use to query Active Directory. It runs on
the DCs, normally on:

- TCP 389 (plaintext LDAP).
- TCP 636 (LDAPS).
- TCP 3268 and 3269 (Global Catalog).

Clients authenticate with a bind operation:

- **Simple bind** sends the credentials directly, in cleartext over plain LDAP.
- **SASL bind** authenticates with Kerberos or NTLM first and reuses that
  security context, which includes a session key.

LDAP signing uses that session key to add a cryptographic checksum to each
message so both sides can confirm its integrity and authenticity. A closely
related control, sealing, uses the same key to encrypt the message contents.
Because both require a session key, they work only with SASL binds; simple bind
is incompatible with signing.

LDAP channel binding protects the encrypted path (LDAPS). It binds a Channel
Binding Token (CBT), derived from the TLS session, to the authentication so the
controller can verify that the authentication belongs to the same TLS channel
the client established. Without it, an attacker in an Adversary-in-the-Middle
position can relay authentication captured over one TLS session and replay it
over a new one.

## Why it matters

- Without signing, LDAP traffic can be modified in transit and authentication
  requests can be relayed.
- Without channel binding, authentication intended for a secure LDAPS channel
  can be relayed to a DC.
- If anonymous directory searches are permitted, unauthenticated clients may
  enumerate objects such as users and groups. Bind acceptance alone does not
  establish that such searches are permitted.

These controls affect credential-relay exposure and directory reconnaissance.

## Findings

| Finding ID | Title |
|------------|-------|
| LDAP-001 | LDAP Signing Not Enforced |
| LDAP-002 | LDAP Channel Binding Not Enforced |
| LDAP-003 | Anonymous LDAP Bind Permitted |

## Tooling

- [Impacket](https://github.com/fortra/impacket): used directly by this check.
- [windapsearch](https://github.com/ropnop/windapsearch): LDAP enumeration.
- [ldapsearch-ad](https://github.com/yaap7/ldapsearch-ad): LDAP enumeration.
- [ldapdomaindump](https://github.com/dirkjanm/ldapdomaindump): directory dump.

## References

- [mollysec: LDAP Signing and Channel Binding Explained](https://mollysec.com/posts/ldap-signing-and-channel-binding-explained/)
- [Microsoft: enable LDAP signing](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-ldap-signing-in-windows-server)
- [Microsoft: how LDAP channel binding works](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing#how-ldap-channel-binding-works)
- [Microsoft: anonymous LDAP operations](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled)
- [Pentest Journeys: LDAP](https://x7331.gitbook.io/boxes/services/tcp/ldap-389-636)