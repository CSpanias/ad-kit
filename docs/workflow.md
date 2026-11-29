# Typical Workflow

A typical Active Directory assessment using `ad-kit` follows the stages below.

## Stage 1: Install Required Tools

```bash
ad-kit tools install all
ad-kit tools status
```

## Stage 2: Enumerate Environment

```bash
ad-kit enum
```

This bootstraps the assessment by:

- Discovering the target domain
- Enumerating Domain Controllers
- Validating a Standard User account
- Validating a Domain Admin account
- Creating user and machine account lists
- Collecting BloodHound data using RustHound-CE
- Dumping NTDS using secretsdump

Session metadata is saved to `ad-kit/session.json` for use by subsequent checks.
After successful Domain Administrator validation, the username is saved and
reused for later prompts. Passwords are not saved.

## Stage 3: Security Assessment Checks

Run all checks:

```bash
ad-kit check all
```

Or run specific checks:

```bash
ad-kit check ldap
ad-kit check ldap pass-pol smb
```

For checks that use NetExec, preflight configures its credential-redacting
audit mode when NetExec is available.

Each assessment run generates:

- Console output (Rich tables)
- Offline HTML findings report (`ad-kit/ad-kit_findings_all.html` for a full run)
- JSON integration export (`ad-kit/ad-kit_findings_all.json` for a full run)
- Evidence files (`ad-kit/evidence/`)

Selected runs use their check names instead of `all`. With `--csacyber`,
SureFormat XML is written instead of JSON.

## Stage 4: Retrieve Artefacts

`ad-kit enum` can generate a Secure Copy Protocol (SCP) command for artefacts collected in the
current run. Select an interface address reachable from your local machine;
see [Artefacts](artefacts.md#retrieval) for details.

The BloodHound `.zip` and NTDS `.ntds` files can be processed using [password-audit](https://github.com/CSpanias/password-audit).