# AD CS Check

Assesses Active Directory Certificate Services (AD CS) for certificate
templates and Certification Authorities vulnerable to known ESC attack paths.

```bash
ad-kit check adcs
```

!!! info "Prerequisite"
    Requires a valid Standard User account (authenticated) and
    [Certipy](https://github.com/ly4k/Certipy) installed.

## Commands run

ad-kit runs Certipy's [`find`](https://github.com/ly4k/Certipy/wiki/08-%E2%80%90-Command-Reference#find) command to enumerate AD CS and detect ESC attack paths:

```bash
certipy find -u <username>@<domain> -p <password> -dc-ip <dc_ip> -stdout -vuln
```

The check reports the ESC classifications supported by its Certipy parser and
documented in Certipy's [Privilege Escalation guide](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation).

## What it checks

The results table lists the certificate templates or Certification Authorities
associated with each detected ESC classification.

ad-kit enumerates certificate templates and Certification Authorities and
reports findings for ESC1, ESC2, ESC3, ESC4, ESC6, ESC7, ESC8, ESC9, ESC10,
ESC11, ESC13, ESC15, ESC16, and ESC17 when Certipy identifies them.

Each finding introduces AD CS and ESC attack vectors and explains their
conditional impact before describing the authenticated operator's Certipy
enumeration and observed classification. Affected templates or authorities
are named in that sentence rather than repeated in a separate report list.
The redacted command and a bounded excerpt of the relevant Certipy results
follow the observation. Template ACLs and CA permissions are retained in the
ESC4 and ESC7 evidence.
Closing notes distinguish configuration indicators from exploitation:
no certificate requests, impersonation, or relay are performed. In
particular, the ESC15 classification does not independently establish the
certification authority's patch status. ESC6, ESC9, ESC10, ESC13, ESC16, and
ESC17 findings also describe conditional paths; their additional
authentication, mapping, service, and privilege prerequisites are not
independently validated. This check does not assess ESC5's broader PKI-object
ACLs, ESC12's HSM and CA-host conditions, or ESC14's explicit certificate
mappings. Certipy does not directly validate the server-side Schannel
certificate-mapping registry settings described for ESC10.

Screenshot evidence retains the redacted command and ESC-specific captured
fields, with affected-object sampling and explicit omission counts. Soft-grey
cards and amber proof highlights match the other report findings. Long
configuration lines remain unwrapped, and each card is labelled with its
affected object names and ESC classification. Version banners and transient
remote-registry retry messages are omitted. Web-enrolment check errors are
recorded as assessment coverage gaps rather than repeated in each finding.
Other diagnostics remain in the closing note; full captured output remains
unchanged.
Remediation uses a direct introduction followed by action bullets.

## How it works

AD CS issues digital certificates that are trusted across the domain. A
certificate that can be used for authentication is effectively an alternative
credential, so a misconfigured template or authority can let a low-privileged
user obtain a certificate for another identity.

- **ESC1** - a template allows an enrollee to supply the subject and low
  privileged users can enrol for authentication-capable certificates.
- **ESC2** - a template permits certificates with an Any Purpose or unrestricted
  EKU.
- **ESC3** - a template can issue Certificate Request Agent certificates.
- **ESC4** - the authenticated user has dangerous control permissions on a
  certificate template.
- **ESC6** - a certification authority allows requester-specified SAN values.
- **ESC7** - the authenticated user has dangerous management permissions on a
  certification authority.
- **ESC8** - Hypertext Transfer Protocol (HTTP)-based certificate enrolment is reachable and vulnerable to
  NT LAN Manager (NTLM) relay.
- **ESC9** - a template is configured to omit the certificate SID security
  extension.
- **ESC10** - Certipy reports a weak certificate-mapping condition; server-side
  mapping settings require separate validation.
- **ESC11** - a certification authority does not enforce encryption for RPC
  certificate requests.
- **ESC13** - a template uses an issuance policy linked to an Active Directory
  group.
- **ESC15** - a legacy Version 1 template permits enrollee-supplied subject
  information and does not validate Application Policies
  ([`CVE-2024-49019`](https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2024-49019)).
- **ESC16** - a certification authority is configured to omit the certificate
  SID security extension.
- **ESC17** - a template permits enrollee-supplied identities for server
  authentication.

## Why it matters

Abusing a vulnerable template or authority can yield a certificate mapped to a
privileged account, providing impersonation, persistence, lateral movement,
and a path to domain compromise.

## Findings

| Finding ID | Title |
|------------|-------|
| ADCS-ESC1 | Certificate Templates Flagged for ESC1 |
| ADCS-ESC2 | Certificate Templates Flagged for ESC2 |
| ADCS-ESC3 | Certificate Templates Flagged for ESC3 |
| ADCS-ESC4 | Certificate Templates Flagged for ESC4 |
| ADCS-ESC6 | Certification Authorities Flagged for ESC6 |
| ADCS-ESC7 | Certification Authorities Flagged for ESC7 |
| ADCS-ESC8 | AD CS Web Enrolment Flagged for NTLM Relay (ESC8) |
| ADCS-ESC9 | Certificate Templates Flagged for ESC9 |
| ADCS-ESC10 | AD CS Configuration Flagged for ESC10 |
| ADCS-ESC11 | Certification Authorities Flagged for ESC11 |
| ADCS-ESC13 | Certificate Templates Flagged for ESC13 |
| ADCS-ESC15 | Certificate Templates Flagged for ESC15 |
| ADCS-ESC16 | Certification Authorities Flagged for ESC16 |
| ADCS-ESC17 | Certificate Templates Flagged for ESC17 |

## Tooling

- [Certipy](https://github.com/ly4k/Certipy): used by this check.

## References

- [SpecterOps - Certified Pre-Owned](https://specterops.io/blog/2021/06/17/certified-pre-owned/)
- [Certipy: ESC attack paths](https://github.com/ly4k/Certipy/wiki)
- [MSRC: CVE-2024-49019](https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2024-49019)
- [Pentest Journeys: AD CS](https://x7331.gitbook.io/boxes/tl-dr/active-directory/general/authentication/ad-cs)