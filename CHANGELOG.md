# Changelog

## Unreleased

- Added highlighted finding summaries above check tables and LDAP and SMB
  evidence observations, with consistent escaping of returned names.
- Migrated NoPAC and Local Administrator checks to direct Impacket calls
  (`getKerberosTGT` and `SMBConnection`); they no longer require NetExec.
  Authentication coercion still requires NetExec.
- Report Local Administrator results as an `ADMIN$`-based indicator; a denied
  `ADMIN$` connection is a clean negative, while failed probes are recorded as
  incomplete, and DC administrator access is no longer exported to SureFormat.
- Reworked the `check` terminal output: a Credentials panel and one-time
  credential prompts, a live progress bar with an `n/total` counter, one result
  line per check with finding IDs, and a condensed impact notice. Verbose check
  output is now in the HTML report only.
- Removed the WebDAV (`webdav`) and separate Print Spooler (`spooler`) coercion
  probes; PrinterBug is now reported only via `coerce_plus`.
- Clarified the coercion finding and docs: a reported technique means its RPC
  interface was reachable and bindable with Standard User credentials, not
  that an outbound authentication callback was triggered or observed.
- Halt NoPAC Kerberos requests once the KDC rejects the supplied credentials,
  avoiding repeated failed-authentication attempts and account-lockout risk.
- SMB-004 screenshot evidence now shows one sample domain controller and one
  sample host (each with write-related lines highlighted) when both are
  affected, with correctly labelled `(+N more DCs)` / `(+N more hosts)`
  counts instead of a single sample always suffixed "more hosts".
- Added a full stop to the first sentence of the preflight impact notice.
- Expanded AD CS findings to cover the additional Certipy-reported ESC
  classifications, including template and certification authority permissions.
  ESC5, ESC12, and ESC14 remain outside this check's automated coverage.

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
