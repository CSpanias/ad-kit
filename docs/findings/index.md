# Findings Reference

Findings are generated during assessment checks and written to a self-contained HTML report in the `ad-kit/` directory. Each finding has a unique ID, title, commentary, remediation guidance, and evidence.

The HTML report groups related findings and provides separate copyable finding
and remediation introductions when a topic has more than one finding. The
finding introduction describes potential impacts rather than confirmed
exploitation; the remediation introduction summarises relevant actions.
Neither introduction is included in the JSON integration export.

Each finding has a collapsed **Screenshot evidence** view. Where available, it
shows captured probe output, with sensitive Lightweight Directory Access Protocol (LDAP) attribute values redacted.
Writable logon script evidence shows a representative assignment, with
additional writable scripts counted. If
screenshot-ready output is unavailable, the view says so rather than presenting
report prose as probe output. These views contain assessment data and should be
handled like the rest of the report. Other report sections and saved evidence
files may contain sensitive data and must also be protected.
Captured cards can optionally be exported as PNG images with
[`--screenshot-images`](../commands/check.md#screenshot-evidence).

## Finding Categories

| Category | Description |
|----------|-------------|
| LDAP | LDAP configuration issues (LDAP-001 to LDAP-003) |
| SMB | Server Message Block (SMB) configuration issues (SMB-001 to SMB-004) |
| ASREP | Authentication Service Response (AS-REP) roasting (ASREP-001 to ASREP-002) |
| KERB | Kerberoasting (KERB-001 to KERB-002) |
| ADCS | Active Directory Certificate Services (AD CS) misconfigurations (ADCS-ESC1, ESC2, ESC3, ESC4, ESC6, ESC7, ESC8, ESC9, ESC10, ESC11, ESC13, ESC15, ESC16, and ESC17) |
| NOPAC | NoPAC vulnerability indicators (NOPAC-001) |
| DNS | Domain Name System (DNS) record creation (DNS-001) |
| SCRIPT | Script path write access (SCRIPT-001) |
| PRIV | Privileged groups/accounts (PRIV-001, PRIV-003, PRIV-004, PRIV-005) |
| DELEG | Delegation (DELEG-001 to DELEG-004) |
| PASS | Password policy and password-not-required accounts (PASS-001 to PASS-002) |
| LDAPINFO | LDAP info exposure (LDAPINFO-001) |
| COERCE | Authentication coercion (COERCE-001) |
| LA | Local administrator access (LA-001 to LA-002) |
| MAQ | Machine Account Quota (MAQ-001) |
| PRE2K | Pre-Windows 2000 computer accounts (PRE2K-001) |
| TOMB | Deleted Active Directory (AD) object access (TOMB-001) |

## Finding Structure

Each finding definition is stored in YAML under `src/ad_kit/findings/<category>.yaml`:

```yaml
LDAP-001:
  id: LDAP-001
  title: LDAP Signing Not Enforced
  commentary: |
    LDAP signing is not required, allowing...
  remediation: |
    Enable LDAP signing...
  references:
    - https://example.com
```

## Report Output

Each run writes an HTML report, such as `ad-kit/ad-kit_findings_all.html` for a
full run or `ad-kit/ad-kit_findings_privileged.html` for one check. Each finding
or its individual commentary, evidence, and remediation sections can be copied
as Markdown. Remediation bullets are displayed as lists in HTML and remain
copyable as Markdown. Affected assets and MAQ, DNS, and Pre2K finding evidence
are included in commentary, and references in remediation. By default, it also writes a JSON
file with the same suffix for integration, containing the YAML ID and
commentary for every finding. Reports contain findings from the current run
only. Multiple selected checks use their names in execution order as the suffix.
A run replaces files with the same suffix and format; older files in other
formats are left untouched.

Evidence is stored in `ad-kit/evidence/`.