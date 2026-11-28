# Changelog

## Unreleased

- Migrated NoPAC and Local Administrator checks to direct Impacket calls
  (`getKerberosTGT` and `SMBConnection`); they no longer require NetExec.
  Authentication coercion still requires NetExec.
- Improved Local Administrator reporting to record login, DNS, and NetBIOS
  failures as incomplete, and to treat `ADMIN$` access as an indicator of
  administrator rights rather than absolute proof.
- Avoid a second Kerberos TGT request after a NoPAC authentication failure to
  reduce account-lockout risk.

## 0.2.0 - 2026-11-28

- Replaced enumeration and several LDAP, SMB, machine-account, and Pre-Windows
  2000 probes with direct Impacket calls. Local administrator, NoPAC, and
  coercion checks still require NetExec.
- Added resource-based constrained delegation reporting and improved
  credential validation, LDAP and SMB evidence, and partial-result handling.
- Skip computer accounts with confirmed missing DNS address records in
  host-based SMB and local administrator checks, while retaining the
  account inventory.
- Simplified check selection and added reusable Domain Administrator username
  prompts; passwords are not stored in session metadata.
- Replaced `check run` and comma-separated check selection with space-separated
  checks, and removed the separate `--dc` export switch.
- Improved temporary-object cleanup handling and reporting for MAQ and DNS.
- Separated SureFormat mapping warnings from preceding check output.

## 0.1.0 - 2026-11-27

- Added automated AD enumeration, assessment checks, and HTML and JSON reports.
- Added optional SureFormat XML export with per-host findings and standard
  service ports for SMB and LDAP.
- Improved error reporting for failed checks and NTDS dumps.
- Added release checks and `ad-kit --version`.
- Added advisory workflow preflight checks and confirmation for higher-impact
  assessment actions.
